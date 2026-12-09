"""URL Detection V2 – Generalization Improvement Experiment Pipeline.

Preserves all V1 models, datasets, and reports untouched.
Saves V2 models under models/v2/ and V2 reports under evaluation/reports/v2/.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from evaluation.evaluation import evaluate_url_predictions
from evaluation.visualizations import (
    plot_confusion_matrix,
    plot_feature_importance,
    plot_model_comparison,
    plot_precision_recall_curves,
    plot_roc_curves,
)
from preprocessing.feature_engineering import LEXICAL_FEATURE_NAMES, URLFeatureExtractor
from src.config import (
    CLASS_NAMES,
    DEFAULT_RISK_THRESHOLDS,
    MENDELEY_LABEL_MAP,
    MODELS_DIR,
    PHIUSIIL_LABEL_MAP,
    PROCESSED_DATA_DIR,
    RANDOM_STATE,
    REPORTS_DIR,
)
from src.train import split_domain_aware

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("url.train_v2")


def _build_models(
    scale_pos_weight: float,
    regularized: bool = False,
) -> Dict[str, Pipeline]:
    """Build LR, RF, and XGBoost pipelines; regularized=True reduces single-feature dominance."""
    lr_c = 0.25 if regularized else 1.0
    rf_max_features = 0.35 if regularized else "sqrt"
    xgb_colsample = 0.45 if regularized else 0.8

    return {
        "Logistic Regression": Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        C=lr_c,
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
                        max_features=rf_max_features,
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
                        colsample_bytree=xgb_colsample,
                        reg_lambda=5.0 if regularized else 1.0,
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


def _evaluate_slices(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    X_full_df: pd.DataFrame,
) -> Dict[str, Any]:
    """Evaluate slice accuracy/recall on challenging URL subsets."""
    slices: Dict[str, Any] = {}

    # 1. Legitimate non-www HTTPS URLs (label == 0)
    m_non_www_https = (y_true == 0) & (X_full_df["is_https"].to_numpy() == 1) & (X_full_df["has_www"].to_numpy() == 0)
    if m_non_www_https.any():
        acc = float((y_pred[m_non_www_https] == 0).mean())
        slices["benign_https_no_www"] = {
            "count": int(m_non_www_https.sum()),
            "specificity_accuracy": round(acc, 4),
            "false_positive_rate": round(1.0 - acc, 4),
        }

    # 2. Deep-path legitimate URLs (label == 0 & path_length > 1)
    m_deep_ben = (y_true == 0) & (X_full_df["path_length"].to_numpy() > 1)
    if m_deep_ben.any():
        acc = float((y_pred[m_deep_ben] == 0).mean())
        slices["benign_deep_path"] = {
            "count": int(m_deep_ben.sum()),
            "specificity_accuracy": round(acc, 4),
            "false_positive_rate": round(1.0 - acc, 4),
        }

    # 3. HTTPS phishing URLs (label == 1 & is_https == 1)
    m_https_phish = (y_true == 1) & (X_full_df["is_https"].to_numpy() == 1)
    if m_https_phish.any():
        rec = float((y_pred[m_https_phish] == 1).mean())
        slices["phishing_https"] = {
            "count": int(m_https_phish.sum()),
            "recall": round(rec, 4),
            "false_negative_rate": round(1.0 - rec, 4),
        }

    return slices


def run_v2_experiments() -> Dict[str, Any]:
    t_start = time.time()
    v2_models_dir = MODELS_DIR / "v2"
    v2_reports_dir = REPORTS_DIR / "v2"
    v2_models_dir.mkdir(parents=True, exist_ok=True)
    v2_reports_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Loading combined_clean.csv (preserving V1 datasets untouched)...")
    df = pd.read_csv(PROCESSED_DATA_DIR / "combined_clean.csv", low_memory=False)

    # Exact same domain-grouped split as V1
    train_idx, val_idx, test_idx, split_info = split_domain_aware(df, random_state=RANDOM_STATE)
    y_all = df["label"].to_numpy()
    m_mask = (df["source"] == "mendeley").to_numpy()
    p_mask = (df["source"] == "phiusiil").to_numpy()

    extractor_all = URLFeatureExtractor(feature_names=LEXICAL_FEATURE_NAMES)
    X_all_38 = extractor_all.transform(df["url"])
    X_full_df = pd.DataFrame(X_all_38, columns=LEXICAL_FEATURE_NAMES)

    X_val_df = X_full_df.iloc[val_idx]
    X_test_df = X_full_df.iloc[test_idx]
    y_train, y_val, y_test = y_all[train_idx], y_all[val_idx], y_all[test_idx]

    n_neg = int((y_train == 0).sum())
    n_pos = int((y_train == 1).sum())
    spw_combined = float(n_neg / max(n_pos, 1))
    spw_mendeley = float((y_all[m_mask] == 0).sum() / max((y_all[m_mask] == 1).sum(), 1))
    spw_phiusiil = float((y_all[p_mask] == 0).sum() / max((y_all[p_mask] == 1).sum(), 1))

    # Define Experiments A, B, C
    feats_a = list(LEXICAL_FEATURE_NAMES)
    feats_b = [f for f in LEXICAL_FEATURE_NAMES if f not in ("is_https", "has_www")]
    feats_c = [f for f in LEXICAL_FEATURE_NAMES if f != "has_www"]  # Reduce collection artifact + regularized subsampling

    experiments_cfg = {
        "Exp_A_All38": {"features": feats_a, "regularized": False},
        "Exp_B_NoHttpsNoWww36": {"features": feats_b, "regularized": False},
        "Exp_C_NoWwwRegularized37": {"features": feats_c, "regularized": True},
    }

    all_results: Dict[str, Any] = {}
    best_candidate = None
    best_score = (-1.0, -1.0)
    best_pipe = None
    best_features: List[str] = []

    for exp_name, cfg in experiments_cfg.items():
        feat_list = cfg["features"]
        col_idx = [LEXICAL_FEATURE_NAMES.index(f) for f in feat_list]
        X_exp = X_all_38[:, col_idx]

        logger.info("=== Running %s (%d features, regularized=%s) ===", exp_name, len(feat_list), cfg["regularized"])
        models = _build_models(scale_pos_weight=spw_combined, regularized=cfg["regularized"])
        exp_out: Dict[str, Any] = {}

        for m_name, pipe in models.items():
            pipe.fit(X_exp[train_idx], y_train)
            val_pred = pipe.predict(X_exp[val_idx])
            val_prob = pipe.predict_proba(X_exp[val_idx])[:, 1]
            val_metrics = evaluate_url_predictions(y_val, val_pred, val_prob)
            val_slices = _evaluate_slices(y_val, val_pred, X_val_df)

            test_pred = pipe.predict(X_exp[test_idx])
            test_prob = pipe.predict_proba(X_exp[test_idx])[:, 1]
            test_metrics = evaluate_url_predictions(y_test, test_pred, test_prob)
            test_slices = _evaluate_slices(y_test, test_pred, X_test_df)

            # Cross-dataset generalization for this experiment/model
            m_models = _build_models(scale_pos_weight=spw_mendeley, regularized=cfg["regularized"])
            m_pipe = m_models[m_name]
            m_pipe.fit(X_exp[m_mask], y_all[m_mask])
            m2p_pred = m_pipe.predict(X_exp[p_mask])
            m2p_prob = m_pipe.predict_proba(X_exp[p_mask])[:, 1]
            m2p = evaluate_url_predictions(y_all[p_mask], m2p_pred, m2p_prob)

            p_models = _build_models(scale_pos_weight=spw_phiusiil, regularized=cfg["regularized"])
            p_pipe = p_models[m_name]
            p_pipe.fit(X_exp[p_mask], y_all[p_mask])
            p2m_pred = p_pipe.predict(X_exp[m_mask])
            p2m_prob = p_pipe.predict_proba(X_exp[m_mask])[:, 1]
            p2m = evaluate_url_predictions(y_all[m_mask], p2m_pred, p2m_prob)

            exp_out[m_name] = {
                "validation": val_metrics,
                "validation_slices": val_slices,
                "test": test_metrics,
                "test_slices": test_slices,
                "mendeley_to_phiusiil": {
                    "macro_f1": round(m2p["macro_f1"], 4),
                    "recall": round(m2p["recall"], 4),
                    "roc_auc": round(m2p["roc_auc"], 4),
                },
                "phiusiil_to_mendeley": {
                    "macro_f1": round(p2m["macro_f1"], 4),
                    "recall": round(p2m["recall"], 4),
                    "roc_auc": round(p2m["roc_auc"], 4),
                },
            }

            logger.info(
                "%s | %-19s -> Val MacroF1=%.4f NonWwwHttpsSpec=%.4f | Test MacroF1=%.4f | M2P=%.4f P2M=%.4f",
                exp_name,
                m_name,
                val_metrics["macro_f1"],
                val_slices.get("benign_https_no_www", {}).get("specificity_accuracy", 0.0),
                test_metrics["macro_f1"],
                m2p["macro_f1"],
                p2m["macro_f1"],
            )

            # V2 selection criterion: among models with strong validation Macro-F1 and recall,
            # prioritize generalization on non-www HTTPS benign URLs (Exp B/C over biased Exp A)
            if exp_name != "Exp_A_All38":
                non_www_spec = val_slices.get("benign_https_no_www", {}).get("specificity_accuracy", 0.0)
                score = (round(0.5 * val_metrics["macro_f1"] + 0.5 * non_www_spec, 4), val_metrics["recall"])
                if score > best_score:
                    best_score = score
                    best_candidate = (exp_name, m_name)
                    best_pipe = pipe
                    best_features = feat_list

        all_results[exp_name] = exp_out

    assert best_candidate is not None and best_pipe is not None
    sel_exp, sel_model_name = best_candidate
    logger.info("Selected V2 model (on validation + generalization): %s / %s", sel_exp, sel_model_name)

    # Generate V2 visualizations for the selected experiment
    sel_col_idx = [LEXICAL_FEATURE_NAMES.index(f) for f in best_features]
    X_sel_test = X_all_38[test_idx][:, sel_col_idx]
    best_test_pred = best_pipe.predict(X_sel_test)
    best_test_prob = best_pipe.predict_proba(X_sel_test)[:, 1]
    best_test_metrics = all_results[sel_exp][sel_model_name]["test"]

    plot_confusion_matrix(
        np.array(best_test_metrics["confusion_matrix"]),
        title=f"V2 Confusion Matrix – {sel_exp} ({sel_model_name})",
        output_dir=v2_reports_dir,
    )

    # Compare all models in selected V2 experiment
    comp_rows = []
    roc_data = {}
    pr_data = {}
    exp_models = _build_models(scale_pos_weight=spw_combined, regularized=experiments_cfg[sel_exp]["regularized"])
    for m_name, m_pipe in exp_models.items():
        m_pipe.fit(X_all_38[train_idx][:, sel_col_idx], y_train)
        prob = m_pipe.predict_proba(X_sel_test)[:, 1]
        roc_data[m_name] = {"y_true": y_test, "y_prob": prob}
        pr_data[m_name] = {"y_true": y_test, "y_prob": prob}
        tm = all_results[sel_exp][m_name]["test"]
        comp_rows.append(
            {
                "model": m_name,
                "accuracy": tm["accuracy"],
                "precision": tm["precision"],
                "recall": tm["recall"],
                "macro_f1": tm["macro_f1"],
                "roc_auc": tm["roc_auc"],
                "pr_auc": tm["pr_auc"],
                "fpr": tm["fpr"],
                "fnr": tm["fnr"],
            }
        )
    comp_df = pd.DataFrame(comp_rows)
    comp_df.to_csv(v2_reports_dir / "model_comparison_v2.csv", index=False)
    plot_model_comparison(comp_df, output_dir=v2_reports_dir)
    plot_roc_curves(roc_data, output_dir=v2_reports_dir)
    plot_precision_recall_curves(pr_data, output_dir=v2_reports_dir)

    clf = best_pipe.named_steps["clf"]
    if hasattr(clf, "feature_importances_"):
        imp_df = pd.DataFrame({"feature": best_features, "importance": clf.feature_importances_}).sort_values(
            "importance", ascending=False
        )
        plot_feature_importance(imp_df, top_n=20, output_dir=v2_reports_dir)

    # Save V2 artifacts under models/v2/
    extractor_v2 = URLFeatureExtractor(feature_names=best_features)
    joblib.dump(best_pipe, v2_models_dir / "best_url_model_v2.pkl")
    joblib.dump(extractor_v2, v2_models_dir / "url_feature_extractor_v2.pkl")
    joblib.dump(best_features, v2_models_dir / "selected_features_v2.pkl")
    joblib.dump(
        {
            "class_names": CLASS_NAMES,
            "mendeley_label_map": MENDELEY_LABEL_MAP,
            "phiusiil_label_map": PHIUSIIL_LABEL_MAP,
        },
        v2_models_dir / "label_mapping_v2.pkl",
    )

    v2_version_map = {
        "Logistic Regression": "url_v2_lr",
        "Random Forest": "url_v2_rf",
        "XGBoost": "url_v2_xgb",
    }
    v2_config = {
        "experiment": sel_exp,
        "best_model_name": sel_model_name,
        "model_version": v2_version_map.get(sel_model_name, "url_v2_lr"),
        "n_features": len(best_features),
        "selected_features": best_features,
        "risk_thresholds": DEFAULT_RISK_THRESHOLDS,
        "random_state": RANDOM_STATE,
        "split_info": split_info,
    }
    with open(v2_models_dir / "model_config_v2.json", "w", encoding="utf-8") as f:
        json.dump(v2_config, f, indent=2)

    final_v2 = {
        "selected_experiment": sel_exp,
        "selected_model": sel_model_name,
        "model_version": v2_config["model_version"],
        "experiments": all_results,
        "total_runtime_seconds": round(time.time() - t_start, 2),
    }
    with open(v2_models_dir / "evaluation_metrics_v2.json", "w", encoding="utf-8") as f:
        json.dump(final_v2, f, indent=2)
    with open(v2_reports_dir / "final_evaluation_v2.json", "w", encoding="utf-8") as f:
        json.dump(final_v2, f, indent=2)

    logger.info("V2 pipeline completed in %.2f seconds.", time.time() - t_start)
    return final_v2


if __name__ == "__main__":
    run_v2_experiments()
