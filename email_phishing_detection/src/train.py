"""Training, TF-IDF validation tuning, source-bias audit, and evaluation for Email Phishing Detection."""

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
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from src.evaluate import (
    evaluate_binary_email_predictions,
    plot_class_distribution,
    plot_confusion_matrix,
    plot_model_comparison,
    plot_pr_curves,
    plot_roc_curves,
)
from src.preprocessing import (
    PROCESSED_DATA_DIR,
    RAW_DATA_DIR,
    REPORTS_DIR,
    load_and_prepare_datasets,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("email.train")

RANDOM_STATE = 42
MODELS_DIR = MODULE_ROOT / "models"
PLOTS_DIR = MODULE_ROOT / "evaluation" / "plots"


def split_group_aware(
    df: pd.DataFrame,
    random_state: int = RANDOM_STATE,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, Dict[str, Any]]:
    """Split emails into ~70% train / 15% val / 15% test keeping identical group_keys together."""
    y = df["label"].to_numpy()
    groups = df["group_key"].astype(str).to_numpy()

    group_df = pd.DataFrame({"group": groups, "label": y}).groupby("group", sort=False)["label"].mean()
    group_labels = (group_df >= 0.5).astype(int)

    tr_g, tmp_g = train_test_split(
        group_labels.index.to_numpy(),
        train_size=0.70,
        stratify=group_labels.to_numpy(),
        random_state=random_state,
    )
    va_g, te_g = train_test_split(
        tmp_g,
        test_size=0.50,
        stratify=group_labels.loc[tmp_g].to_numpy(),
        random_state=random_state,
    )

    g_series = pd.Series(groups)
    tr_idx = np.where(g_series.isin(set(tr_g)))[0]
    va_idx = np.where(g_series.isin(set(va_g)))[0]
    te_idx = np.where(g_series.isin(set(te_g)))[0]

    # Verify zero overlap
    assert len(set(groups[tr_idx]) & set(groups[va_idx])) == 0
    assert len(set(groups[tr_idx]) & set(groups[te_idx])) == 0
    assert len(set(groups[va_idx]) & set(groups[te_idx])) == 0

    texts = df["text"].to_numpy()
    assert len(set(texts[tr_idx]) & set(texts[va_idx])) == 0
    assert len(set(texts[tr_idx]) & set(texts[te_idx])) == 0
    assert len(set(texts[va_idx]) & set(texts[te_idx])) == 0

    info = {
        "method": "Group-aware stratified split on normalized text hash (group_key)",
        "random_state": random_state,
        "train_rows": int(len(tr_idx)),
        "val_rows": int(len(va_idx)),
        "test_rows": int(len(te_idx)),
        "train_phishing_pct": round(100.0 * float(y[tr_idx].mean()), 2),
        "val_phishing_pct": round(100.0 * float(y[va_idx].mean()), 2),
        "test_phishing_pct": round(100.0 * float(y[te_idx].mean()), 2),
        "group_overlap_all_pairs": 0,
        "text_overlap_all_pairs": 0,
    }
    return tr_idx, va_idx, te_idx, info


def run_source_bias_audit(
    X_train_text: np.ndarray,
    y_train: np.ndarray,
    vectorizer: TfidfVectorizer,
    lr_model: LogisticRegression,
    reports_dir: Path,
) -> Dict[str, Any]:
    """Inspect top phishing vs legitimate TF-IDF tokens to audit Enron vs Nazario source bias."""
    feature_names = np.array(vectorizer.get_feature_names_out())
    coefs = lr_model.coef_[0]
    top_phish_idx = np.argsort(coefs)[::-1][:20]
    top_legit_idx = np.argsort(coefs)[:20]

    enron_markers = {"enron", "ect", "hou", "hpl", "ferc", "kaminski", "vince", "daren", "ees", "tw"}
    legit_tokens = [str(feature_names[i]) for i in top_legit_idx]
    enron_hits = [tok for tok in legit_tokens if any(m in tok.split() for m in enron_markers)]

    audit = {
        "warning": (
            "All PHISHING (1) samples come from Nazario and all LEGITIMATE (0) samples come from Enron. "
            "Independent cross-source generalization CANNOT be established from these two single-class sources alone."
        ),
        "top_20_phishing_tokens": [
            {"token": str(feature_names[i]), "coef": round(float(coefs[i]), 4)} for i in top_phish_idx
        ],
        "top_20_legitimate_tokens": [
            {"token": str(feature_names[i]), "coef": round(float(coefs[i]), 4)} for i in top_legit_idx
        ],
        "enron_corporate_tokens_in_top_legitimate": enron_hits,
    }
    with open(reports_dir / "bias_audit.json", "w", encoding="utf-8") as f:
        json.dump(audit, f, indent=2)
    return audit


def train_and_evaluate_pipeline(
    raw_dir: Path | str = RAW_DATA_DIR,
    processed_dir: Path | str = PROCESSED_DATA_DIR,
    models_dir: Path | str = MODELS_DIR,
    reports_dir: Path | str = REPORTS_DIR,
    plots_dir: Path | str = PLOTS_DIR,
) -> Dict[str, Any]:
    """Execute complete email preprocessing, TF-IDF tuning, model selection, testing, and saving."""
    t_start = time.time()
    m_dir = Path(models_dir)
    rep_dir = Path(reports_dir)
    plt_dir = Path(plots_dir)
    m_dir.mkdir(parents=True, exist_ok=True)
    rep_dir.mkdir(parents=True, exist_ok=True)
    plt_dir.mkdir(parents=True, exist_ok=True)

    # Phase 1: Preprocessing
    df, prep_stats = load_and_prepare_datasets(
        raw_dir=raw_dir,
        processed_dir=processed_dir,
        reports_dir=rep_dir,
        save_outputs=True,
    )
    plot_class_distribution(
        prep_stats["final_class_distribution"]["LEGITIMATE (0)"],
        prep_stats["final_class_distribution"]["PHISHING (1)"],
        plots_dir=plt_dir,
    )

    # Phase 2: Group-aware stratified split BEFORE any TF-IDF fitting
    tr_idx, va_idx, te_idx, split_info = split_group_aware(df, random_state=RANDOM_STATE)
    X_tr_txt, y_tr = df.iloc[tr_idx]["text"].to_numpy(), df.iloc[tr_idx]["label"].to_numpy()
    X_va_txt, y_va = df.iloc[va_idx]["text"].to_numpy(), df.iloc[va_idx]["label"].to_numpy()
    X_te_txt, y_te = df.iloc[te_idx]["text"].to_numpy(), df.iloc[te_idx]["label"].to_numpy()

    # Phase 3 & 4: TF-IDF & Model hyperparameter selection using VALIDATION set only
    ngram_candidates = [(1, 1), (1, 2)]
    lr_c_candidates = [0.5, 1.0, 2.0]
    nb_alpha_candidates = [0.1, 0.5, 1.0]

    best_lr_cfg = None
    best_lr_val_score = (-1.0, -1.0)
    best_nb_cfg = None
    best_nb_val_score = (-1.0, -1.0)

    tuning_log = []
    for ngram_range in ngram_candidates:
        vec = TfidfVectorizer(
            ngram_range=ngram_range,
            min_df=2,
            max_df=0.95,
            max_features=30_000,
            sublinear_tf=True,
            strip_accents="unicode",
        )
        X_tr_vec = vec.fit_transform(X_tr_txt)
        X_va_vec = vec.transform(X_va_txt)

        for c_val in lr_c_candidates:
            clf = LogisticRegression(
                C=c_val,
                class_weight="balanced",
                max_iter=1000,
                random_state=RANDOM_STATE,
            )
            clf.fit(X_tr_vec, y_tr)
            va_pred = clf.predict(X_va_vec)
            va_prob = clf.predict_proba(X_va_vec)[:, 1]
            va_m = evaluate_binary_email_predictions(y_va, va_pred, va_prob)
            score = (round(va_m["macro_f1"], 6), round(va_m["pr_auc"], 6))
            tuning_log.append({"model": "Logistic Regression", "ngram_range": list(ngram_range), "C": c_val, "val_macro_f1": va_m["macro_f1"], "val_pr_auc": va_m["pr_auc"], "val_recall": va_m["recall"]})
            if score > best_lr_val_score:
                best_lr_val_score = score
                best_lr_cfg = {"ngram_range": ngram_range, "C": c_val, "vec": vec, "clf": clf, "val_metrics": va_m}

        for alpha_val in nb_alpha_candidates:
            clf = MultinomialNB(alpha=alpha_val, fit_prior=True)
            clf.fit(X_tr_vec, y_tr)
            va_pred = clf.predict(X_va_vec)
            va_prob = clf.predict_proba(X_va_vec)[:, 1]
            va_m = evaluate_binary_email_predictions(y_va, va_pred, va_prob)
            score = (round(va_m["macro_f1"], 6), round(va_m["pr_auc"], 6))
            tuning_log.append({"model": "Multinomial Naive Bayes", "ngram_range": list(ngram_range), "alpha": alpha_val, "val_macro_f1": va_m["macro_f1"], "val_pr_auc": va_m["pr_auc"], "val_recall": va_m["recall"]})
            if score > best_nb_val_score:
                best_nb_val_score = score
                best_nb_cfg = {"ngram_range": ngram_range, "alpha": alpha_val, "vec": vec, "clf": clf, "val_metrics": va_m}

    assert best_lr_cfg is not None and best_nb_cfg is not None

    # Compare best LR vs best MNB on VALIDATION and evaluate once on untouched TEST set
    candidates = {
        "Logistic Regression": best_lr_cfg,
        "Multinomial Naive Bayes": best_nb_cfg,
    }
    results: Dict[str, Any] = {}
    roc_data: Dict[str, Dict[str, np.ndarray]] = {}
    pr_data: Dict[str, Dict[str, np.ndarray]] = {}

    for m_name, cfg in candidates.items():
        X_te_vec = cfg["vec"].transform(X_te_txt)
        te_pred = cfg["clf"].predict(X_te_vec)
        te_prob = cfg["clf"].predict_proba(X_te_vec)[:, 1]
        te_m = evaluate_binary_email_predictions(y_te, te_pred, te_prob)

        results[m_name] = {
            "hyperparameters": {k: (list(v) if isinstance(v, tuple) else v) for k, v in cfg.items() if k in ("ngram_range", "C", "alpha")},
            "validation": cfg["val_metrics"],
            "test": te_m,
        }
        roc_data[m_name] = {"y_true": y_te, "y_prob": te_prob}
        pr_data[m_name] = {"y_true": y_te, "y_prob": te_prob}
        logger.info(
            "%s -> Val Macro-F1=%.4f PR-AUC=%.4f Recall=%.4f | Test Macro-F1=%.4f PR-AUC=%.4f Recall=%.4f",
            m_name,
            cfg["val_metrics"]["macro_f1"],
            cfg["val_metrics"]["pr_auc"],
            cfg["val_metrics"]["recall"],
            te_m["macro_f1"],
            te_m["pr_auc"],
            te_m["recall"],
        )

    # Select final model strictly on validation performance
    best_model_name = max(
        results.keys(),
        key=lambda m: (results[m]["validation"]["macro_f1"], results[m]["validation"]["pr_auc"], results[m]["validation"]["recall"]),
    )
    best_cfg = candidates[best_model_name]
    model_version = "email_tfidf_lr_v1" if best_model_name == "Logistic Regression" else "email_tfidf_nb_v1"
    logger.info("Selected Email Model (on validation): %s (%s)", best_model_name, model_version)

    # Bias audit using LR coefficients
    bias_audit = run_source_bias_audit(X_tr_txt, y_tr, best_lr_cfg["vec"], best_lr_cfg["clf"], rep_dir)

    # Phase 5: Plots & Reports
    plot_confusion_matrix(
        np.array(results[best_model_name]["test"]["confusion_matrix"]),
        title=f"Email Confusion Matrix – {best_model_name} (Test Set)",
        plots_dir=plt_dir,
    )
    plot_roc_curves(roc_data, plots_dir=plt_dir)
    plot_pr_curves(pr_data, plots_dir=plt_dir)

    comp_df = pd.DataFrame(
        [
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
    )
    comp_df.to_csv(rep_dir / "model_comparison.csv", index=False)
    plot_model_comparison(comp_df, plots_dir=plt_dir)

    with open(rep_dir / "classification_report.json", "w", encoding="utf-8") as f:
        json.dump(results[best_model_name]["test"]["classification_report"], f, indent=2)

    # Phase 6: Save Artifacts
    joblib.dump(best_cfg["clf"], m_dir / "best_email_model.pkl")
    joblib.dump(best_cfg["vec"], m_dir / "tfidf_vectorizer.pkl")

    feature_config = {
        "vectorizer": "TfidfVectorizer",
        "ngram_range": list(best_cfg["ngram_range"]),
        "min_df": 2,
        "max_df": 0.95,
        "max_features": 30_000,
        "sublinear_tf": True,
        "vocab_size": int(len(best_cfg["vec"].vocabulary_)),
    }
    with open(m_dir / "feature_config.json", "w", encoding="utf-8") as f:
        json.dump(feature_config, f, indent=2)

    model_config = {
        "best_model_name": best_model_name,
        "model_version": model_version,
        "label_mapping": {"0": "LEGITIMATE", "1": "PHISHING"},
        "hyperparameters": results[best_model_name]["hyperparameters"],
        "risk_thresholds": {"decision_threshold": 0.50},
        "random_state": RANDOM_STATE,
    }
    with open(m_dir / "model_config.json", "w", encoding="utf-8") as f:
        json.dump(model_config, f, indent=2)

    eval_payload = {
        "best_model_name": best_model_name,
        "model_version": model_version,
        "models": results,
        "tuning_log": tuning_log,
    }
    with open(m_dir / "evaluation_metrics.json", "w", encoding="utf-8") as f:
        json.dump(eval_payload, f, indent=2)

    training_meta = {
        "preprocessing_stats": prep_stats,
        "split_info": split_info,
        "bias_audit_summary": bias_audit["warning"],
        "total_training_seconds": round(time.time() - t_start, 2),
    }
    with open(m_dir / "training_metadata.json", "w", encoding="utf-8") as f:
        json.dump(training_meta, f, indent=2)

    logger.info("Email training pipeline completed in %.2f seconds.", time.time() - t_start)
    return {**eval_payload, **training_meta}


if __name__ == "__main__":
    train_and_evaluate_pipeline()
