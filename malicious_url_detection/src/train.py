"""End-to-end reproducible training pipeline for ThreatFusion AI Malicious URL Detection."""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from evaluation.evaluation import evaluate_url_predictions
from evaluation.visualizations import (
    plot_class_distribution,
    plot_confusion_matrix,
    plot_feature_importance,
    plot_model_comparison,
    plot_precision_recall_curves,
    plot_roc_curves,
)
from preprocessing.data_cleaning import (
    clean_mendeley_dataset,
    clean_phiusiil_dataset,
    integrate_and_deduplicate_datasets,
)
from preprocessing.data_loader import generate_dataset_inspection_report, load_raw_datasets
from preprocessing.feature_engineering import LEXICAL_FEATURE_NAMES, URLFeatureExtractor
from src.config import (
    BEST_MODEL_FILE,
    CLASS_NAMES,
    DEFAULT_RISK_THRESHOLDS,
    EVALUATION_METRICS_FILE,
    FEATURE_EXTRACTOR_FILE,
    LABEL_MAPPING_FILE,
    MENDELEY_LABEL_MAP,
    MODEL_CONFIG_FILE,
    MODEL_VERSIONS,
    MODELS_DIR,
    PHIUSIIL_LABEL_MAP,
    PROCESSED_DATA_DIR,
    RANDOM_STATE,
    RAW_DATA_DIR,
    REPORTS_DIR,
    SELECTED_FEATURES_FILE,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("url.train")


def split_domain_aware(
    df: pd.DataFrame,
    random_state: int = RANDOM_STATE,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, Dict[str, Any]]:
    """Split DataFrame into 70% train / 15% val / 15% test using fast domain-grouped stratification."""
    groups = df["domain"].fillna("").astype(str).to_numpy().copy()
    empty_mask = groups == ""
    if empty_mask.any():
        groups[empty_mask] = [f"__empty_{i}" for i in np.where(empty_mask)[0]]

    y = df["label"].to_numpy()
    group_series = pd.Series(groups)
    # Assign each unique domain a representative majority label for stratified domain splitting
    domain_df = pd.DataFrame({"group": groups, "label": y}).groupby("group", sort=False)["label"].mean()
    domain_labels = (domain_df >= 0.5).astype(int)

    if len(domain_labels) >= 20 and domain_labels.nunique() > 1:
        tr_doms, tmp_doms = train_test_split(
            domain_labels.index.to_numpy(),
            train_size=0.70,
            stratify=domain_labels.to_numpy(),
            random_state=random_state,
        )
        tmp_labels = domain_labels.loc[tmp_doms].to_numpy()
        val_doms, te_doms = train_test_split(
            tmp_doms,
            test_size=0.50,
            stratify=tmp_labels,
            random_state=random_state,
        )
        tr_set, val_set, te_set = set(tr_doms), set(val_doms), set(te_doms)
        train_idx = np.where(group_series.isin(tr_set))[0]
        val_idx = np.where(group_series.isin(val_set))[0]
        test_idx = np.where(group_series.isin(te_set))[0]
        method = "Domain-grouped stratified split (zero domain overlap)"
    else:
        idx_all = np.arange(len(df))
        train_idx, temp_idx = train_test_split(idx_all, train_size=0.70, stratify=y, random_state=random_state)
        val_idx, test_idx = train_test_split(temp_idx, test_size=0.50, stratify=y[temp_idx], random_state=random_state)
        method = "Stratified random fallback (small subset)"

    train_domains = set(df.iloc[train_idx]["domain"]) - {""}
    val_domains = set(df.iloc[val_idx]["domain"]) - {""}
    test_domains = set(df.iloc[test_idx]["domain"]) - {""}

    split_info = {
        "method": method,
        "train_rows": int(len(train_idx)),
        "val_rows": int(len(val_idx)),
        "test_rows": int(len(test_idx)),
        "train_phishing_pct": round(100.0 * float(y[train_idx].mean()), 2),
        "val_phishing_pct": round(100.0 * float(y[val_idx].mean()), 2),
        "test_phishing_pct": round(100.0 * float(y[test_idx].mean()), 2),
        "domain_overlap_train_test": len(train_domains & test_domains),
        "domain_overlap_train_val": len(train_domains & val_domains),
    }
    return train_idx, val_idx, test_idx, split_info


def _build_models(scale_pos_weight: float) -> Dict[str, Pipeline]:
    return {
        "Logistic Regression": Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
        "Random Forest": Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=150,
                        max_depth=24,
                        min_samples_leaf=2,
                        class_weight="balanced_subsample",
                        n_jobs=-1,
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
        "XGBoost": Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "clf",
                    XGBClassifier(
                        n_estimators=200,
                        max_depth=8,
                        learning_rate=0.1,
                        subsample=0.8,
                        colsample_bytree=0.8,
                        scale_pos_weight=scale_pos_weight,
                        tree_method="hist",
                        eval_metric="logloss",
                        n_jobs=-1,
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
    }


def _evaluate_cross_dataset_shift(
    extractor: URLFeatureExtractor,
    combined_df: pd.DataFrame,
    run_check: bool = True,
) -> Dict[str, Any]:
    """Evaluate how a model trained on one dataset generalizes to the other dataset."""
    if not run_check:
        return {"status": "skipped"}

    m_df = combined_df[combined_df["source"] == "mendeley"]
    p_df = combined_df[combined_df["source"] == "phiusiil"]
    if len(m_df) < 100 or len(p_df) < 100:
        return {"status": "skipped", "reason": "insufficient rows per source"}

    X_m = extractor.transform(m_df["url"])
    y_m = m_df["label"].to_numpy()
    X_p = extractor.transform(p_df["url"])
    y_p = p_df["label"].to_numpy()

    results = {}
    for direction, (X_tr, y_tr, X_te, y_te) in [
        ("mendeley_to_phiusiil", (X_m, y_m, X_p, y_p)),
        ("phiusiil_to_mendeley", (X_p, y_p, X_m, y_m)),
    ]:
        rf = RandomForestClassifier(
            n_estimators=80,
            max_depth=20,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        )
        rf.fit(X_tr, y_tr)
        pred = rf.predict(X_te)
        prob = rf.predict_proba(X_te)[:, 1]
        m = evaluate_url_predictions(y_te, pred, prob)
        results[direction] = {
            "accuracy": round(m["accuracy"], 4),
            "precision": round(m["precision"], 4),
            "recall": round(m["recall"], 4),
            "macro_f1": round(m["macro_f1"], 4),
            "roc_auc": round(m["roc_auc"], 4),
        }
    return {"status": "completed", "cross_dataset": results}


def train_and_evaluate_pipeline(
    raw_dir: Path | str = RAW_DATA_DIR,
    processed_dir: Path | str = PROCESSED_DATA_DIR,
    models_dir: Path | str = MODELS_DIR,
    reports_dir: Path | str = REPORTS_DIR,
    nrows_mendeley: Optional[int] = None,
    nrows_phiusiil: Optional[int] = None,
    save_processed: bool = True,
    run_cross_dataset_check: bool = True,
) -> Dict[str, Any]:
    """Execute the full Malicious URL Detection training, validation, testing, and saving pipeline."""
    t_start = time.time()
    m_dir = Path(models_dir)
    r_dir = Path(reports_dir)
    m_dir.mkdir(parents=True, exist_ok=True)
    r_dir.mkdir(parents=True, exist_ok=True)

    # Phase 1: Load & Inspect
    logger.info("Loading Mendeley and PhiUSIIL URL datasets...")
    df_m_raw, df_p_raw = load_raw_datasets(
        raw_dir=raw_dir,
        nrows_mendeley=nrows_mendeley,
        nrows_phiusiil=nrows_phiusiil,
    )
    generate_dataset_inspection_report(df_m_raw, df_p_raw, reports_dir=r_dir)

    # Phase 2: Clean, normalize, map labels, and deduplicate
    logger.info("Cleaning and mapping labels...")
    m_clean, m_summary = clean_mendeley_dataset(df_m_raw)
    p_clean, p_summary = clean_phiusiil_dataset(df_p_raw)
    del df_m_raw, df_p_raw

    combined_df, prep_summary = integrate_and_deduplicate_datasets(
        m_clean,
        p_clean,
        processed_dir=processed_dir,
        reports_dir=r_dir,
        m_summary=m_summary,
        p_summary=p_summary,
        save_processed=save_processed,
    )

    m_counts = {int(k): int(v) for k, v in m_clean["label"].value_counts().to_dict().items()}
    p_counts = {int(k): int(v) for k, v in p_clean["label"].value_counts().to_dict().items()}
    c_counts = {int(k): int(v) for k, v in combined_df["label"].value_counts().to_dict().items()}
    plot_class_distribution(m_counts, p_counts, c_counts, output_dir=r_dir)

    # Phase 4: Domain-grouped 70 / 15 / 15 split BEFORE any learned preprocessing
    logger.info("Splitting combined dataset (70/15/15 domain-grouped stratified)...")
    train_idx, val_idx, test_idx, split_info = split_domain_aware(combined_df, random_state=RANDOM_STATE)
    logger.info("Split info: %s", split_info)

    # Phase 3: Offline lexical feature extraction
    logger.info("Extracting offline lexical URL features (%d features)...", len(LEXICAL_FEATURE_NAMES))
    extractor = URLFeatureExtractor(feature_names=LEXICAL_FEATURE_NAMES)
    X_all = extractor.transform(combined_df["url"])
    y_all = combined_df["label"].to_numpy()

    X_train, y_train = X_all[train_idx], y_all[train_idx]
    X_val, y_val = X_all[val_idx], y_all[val_idx]
    X_test, y_test = X_all[test_idx], y_all[test_idx]

    # Phase 5: Train and compare models
    n_neg = int((y_train == 0).sum())
    n_pos = int((y_train == 1).sum())
    scale_pos_weight = float(n_neg / max(n_pos, 1))
    models = _build_models(scale_pos_weight=scale_pos_weight)

    results: Dict[str, Dict[str, Any]] = {}
    roc_data: Dict[str, Dict[str, np.ndarray]] = {}
    pr_data: Dict[str, Dict[str, np.ndarray]] = {}
    trained_models: Dict[str, Pipeline] = {}

    for name, pipe in models.items():
        logger.info("Training %s ...", name)
        t0 = time.time()
        pipe.fit(X_train, y_train)
        train_sec = round(time.time() - t0, 2)
        trained_models[name] = pipe

        val_pred = pipe.predict(X_val)
        val_prob = pipe.predict_proba(X_val)[:, 1]
        val_metrics = evaluate_url_predictions(y_val, val_pred, val_prob)

        test_pred = pipe.predict(X_test)
        test_prob = pipe.predict_proba(X_test)[:, 1]
        test_metrics = evaluate_url_predictions(y_test, test_pred, test_prob)

        results[name] = {
            "train_time_sec": train_sec,
            "validation": val_metrics,
            "test": test_metrics,
        }
        roc_data[name] = {"y_true": y_test, "y_prob": test_prob}
        pr_data[name] = {"y_true": y_test, "y_prob": test_prob}
        logger.info(
            "%s -> Val Macro-F1: %.4f, Val Recall: %.4f | Test Macro-F1: %.4f, Test ROC-AUC: %.4f",
            name,
            val_metrics["macro_f1"],
            val_metrics["recall"],
            test_metrics["macro_f1"],
            test_metrics["roc_auc"],
        )

    # Select best model strictly on VALIDATION performance (macro_f1, tie-break recall)
    best_model_name = max(
        results.keys(),
        key=lambda m: (results[m]["validation"]["macro_f1"], results[m]["validation"]["recall"]),
    )
    best_model = trained_models[best_model_name]
    logger.info("Best URL model selected on validation: %s", best_model_name)

    # Per-source breakdown on held-out test set for best model
    test_sources = combined_df.iloc[test_idx]["source"].to_numpy()
    best_test_pred = best_model.predict(X_test)
    best_test_prob = best_model.predict_proba(X_test)[:, 1]
    per_source_test = {}
    for src_name in ["mendeley", "phiusiil"]:
        mask = test_sources == src_name
        if mask.any() and len(np.unique(y_test[mask])) > 1:
            per_source_test[src_name] = evaluate_url_predictions(y_test[mask], best_test_pred[mask], best_test_prob[mask])

    # Cross-dataset shift check
    cross_dataset_report = _evaluate_cross_dataset_shift(extractor, combined_df, run_check=run_cross_dataset_check)

    # Phase 5/11 Visualizations & Reports
    comp_rows = [
        {
            "model": m,
            "accuracy": results[m]["test"]["accuracy"],
            "precision": results[m]["test"]["precision"],
            "recall": results[m]["test"]["recall"],
            "macro_f1": results[m]["test"]["macro_f1"],
            "weighted_f1": results[m]["test"]["weighted_f1"],
            "roc_auc": results[m]["test"]["roc_auc"],
            "pr_auc": results[m]["test"]["pr_auc"],
            "fpr": results[m]["test"]["fpr"],
            "fnr": results[m]["test"]["fnr"],
        }
        for m in results
    ]
    comp_df = pd.DataFrame(comp_rows)
    comp_df.to_csv(r_dir / "model_comparison.csv", index=False)

    plot_model_comparison(comp_df, output_dir=r_dir)
    plot_confusion_matrix(
        np.array(results[best_model_name]["test"]["confusion_matrix"]),
        title=f"Confusion Matrix – {best_model_name} (Test Set)",
        output_dir=r_dir,
    )
    plot_roc_curves(roc_data, output_dir=r_dir)
    plot_precision_recall_curves(pr_data, output_dir=r_dir)

    # Feature importance from tree-based model (best model if tree-based, else Random Forest)
    imp_model = best_model.named_steps["clf"]
    if not hasattr(imp_model, "feature_importances_"):
        imp_model = trained_models["Random Forest"].named_steps["clf"]
    imp_df = pd.DataFrame(
        {"feature": LEXICAL_FEATURE_NAMES, "importance": imp_model.feature_importances_}
    ).sort_values("importance", ascending=False).reset_index(drop=True)
    plot_feature_importance(imp_df, top_n=20, output_dir=r_dir)

    with open(r_dir / "classification_report.json", "w", encoding="utf-8") as f:
        json.dump(results[best_model_name]["test"]["classification_report"], f, indent=2)

    # Phase 7: Save Model Artifacts
    joblib.dump(best_model, m_dir / BEST_MODEL_FILE.name)
    joblib.dump(extractor, m_dir / FEATURE_EXTRACTOR_FILE.name)
    joblib.dump(list(LEXICAL_FEATURE_NAMES), m_dir / SELECTED_FEATURES_FILE.name)
    joblib.dump(
        {
            "class_names": CLASS_NAMES,
            "mendeley_label_map": MENDELEY_LABEL_MAP,
            "phiusiil_label_map": PHIUSIIL_LABEL_MAP,
        },
        m_dir / LABEL_MAPPING_FILE.name,
    )

    model_config = {
        "best_model_name": best_model_name,
        "model_version": MODEL_VERSIONS.get(best_model_name, "url_model_v1"),
        "n_features": len(LEXICAL_FEATURE_NAMES),
        "selected_features": list(LEXICAL_FEATURE_NAMES),
        "risk_thresholds": DEFAULT_RISK_THRESHOLDS,
        "random_state": RANDOM_STATE,
        "split_info": split_info,
    }
    with open(m_dir / MODEL_CONFIG_FILE.name, "w", encoding="utf-8") as f:
        json.dump(model_config, f, indent=2)

    final_eval = {
        "best_model_name": best_model_name,
        "model_version": model_config["model_version"],
        "split_info": split_info,
        "preprocessing_summary": prep_summary,
        "models": results,
        "per_source_test_best_model": per_source_test,
        "cross_dataset_generalization": cross_dataset_report,
        "top_10_features": imp_df.head(10).to_dict(orient="records"),
        "total_pipeline_seconds": round(time.time() - t_start, 2),
    }
    with open(m_dir / EVALUATION_METRICS_FILE.name, "w", encoding="utf-8") as f:
        json.dump(final_eval, f, indent=2)
    with open(r_dir / "final_evaluation.json", "w", encoding="utf-8") as f:
        json.dump(final_eval, f, indent=2)

    logger.info("URL training pipeline completed in %.2f seconds.", time.time() - t_start)
    return final_eval


if __name__ == "__main__":
    train_and_evaluate_pipeline()
