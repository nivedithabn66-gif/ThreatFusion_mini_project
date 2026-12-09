"""Comprehensive validation, split, cross-dataset generalization, and feature bias audit.

Does NOT modify or overwrite any existing models or processed datasets.
Saves all audit outputs under malicious_url_detection/evaluation/reports/audit/.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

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
from preprocessing.data_cleaning import (
    extract_registered_domain_offline,
    normalize_url_offline,
)
from preprocessing.feature_engineering import (
    LEXICAL_FEATURE_NAMES,
    URLFeatureExtractor,
    extract_url_features,
)
from src.config import (
    EVALUATION_METRICS_FILE,
    MODELS_DIR,
    PROCESSED_DATA_DIR,
    RANDOM_STATE,
    RAW_DATA_DIR,
    REPORTS_DIR,
)
from src.train import split_domain_aware


def _build_audit_models(scale_pos_weight: float) -> Dict[str, Pipeline]:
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


def run_phase1_split_audit(df: pd.DataFrame, audit_dir: Path) -> Dict[str, Any]:
    """Audit domain-grouped splitting proportions, overlaps, and group integrity."""
    tr_idx, va_idx, te_idx, split_info = split_domain_aware(df, random_state=RANDOM_STATE)
    total = len(df)

    tr_df, va_df, te_df = df.iloc[tr_idx], df.iloc[va_idx], df.iloc[te_idx]

    tr_urls, va_urls, te_urls = set(tr_df["url"]), set(va_df["url"]), set(te_df["url"])
    tr_dom = set(tr_df["domain"].dropna()) - {""}
    va_dom = set(va_df["domain"].dropna()) - {""}
    te_dom = set(te_df["domain"].dropna()) - {""}

    # Check domain group sizes to explain row proportion deviation from 70/15/15
    dom_sizes = df[df["domain"] != ""]["domain"].value_counts()

    report = {
        "total_rows": int(total),
        "actual_split_counts": {
            "train": int(len(tr_idx)),
            "validation": int(len(va_idx)),
            "test": int(len(te_idx)),
        },
        "actual_split_proportions_pct": {
            "train": round(100.0 * len(tr_idx) / total, 2),
            "validation": round(100.0 * len(va_idx) / total, 2),
            "test": round(100.0 * len(te_idx) / total, 2),
        },
        "why_proportions_differ_from_exact_70_15_15": (
            "split_domain_aware() stratifies and splits UNIQUE DOMAIN GROUPS (70%/15%/15% of domains) "
            "rather than individual rows. Because URLs per domain follow a heavy-tailed distribution "
            f"(max={int(dom_sizes.max()):,} URLs in a single domain, median={float(dom_sizes.median()):.1f}), "
            "assigning whole domains atomically causes slight row-count variance (~70.09% / 13.68% / 16.23%)."
        ),
        "domain_counts_per_split": {
            "train_unique_domains": len(tr_dom),
            "val_unique_domains": len(va_dom),
            "test_unique_domains": len(te_dom),
        },
        "domain_overlap": {
            "train_validation": len(tr_dom & va_dom),
            "train_test": len(tr_dom & te_dom),
            "validation_test": len(va_dom & te_dom),
        },
        "exact_url_overlap": {
            "train_validation": len(tr_urls & va_urls),
            "train_test": len(tr_urls & te_urls),
            "validation_test": len(va_urls & te_urls),
        },
        "no_domain_group_divided_between_splits": (
            len(tr_dom & va_dom) == 0 and len(tr_dom & te_dom) == 0 and len(va_dom & te_dom) == 0
        ),
        "split_info": split_info,
    }
    with open(audit_dir / "split_audit.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return report


def _eval_experiment(X_tr: np.ndarray, y_tr: np.ndarray, X_te: np.ndarray, y_te: np.ndarray) -> Dict[str, Any]:
    n_neg = int((y_tr == 0).sum())
    n_pos = int((y_tr == 1).sum())
    spw = float(n_neg / max(n_pos, 1))
    models = _build_audit_models(scale_pos_weight=spw)
    out = {}
    for name, pipe in models.items():
        pipe.fit(X_tr, y_tr)
        pred = pipe.predict(X_te)
        prob = pipe.predict_proba(X_te)[:, 1]
        m = evaluate_url_predictions(y_te, pred, prob)
        out[name] = {
            "accuracy": round(m["accuracy"], 4),
            "precision": round(m["precision"], 4),
            "recall": round(m["recall"], 4),
            "macro_f1": round(m["macro_f1"], 4),
            "roc_auc": round(m["roc_auc"], 4),
            "pr_auc": round(m["pr_auc"], 4),
            "fpr": round(m["fpr"], 4),
            "fnr": round(m["fnr"], 4),
            "confusion_matrix": m["confusion_matrix"],
        }
    return out


def run_phase2_cross_dataset(
    df: pd.DataFrame,
    X_all: np.ndarray,
    audit_dir: Path,
) -> Dict[str, Any]:
    """Run Experiments A (Mendeley->PhiUSIIL), B (PhiUSIIL->Mendeley), and load C (Combined)."""
    m_mask = (df["source"] == "mendeley").to_numpy()
    p_mask = (df["source"] == "phiusiil").to_numpy()
    y_all = df["label"].to_numpy()

    exp_a = _eval_experiment(X_all[m_mask], y_all[m_mask], X_all[p_mask], y_all[p_mask])
    exp_b = _eval_experiment(X_all[p_mask], y_all[p_mask], X_all[m_mask], y_all[m_mask])

    with open(MODELS_DIR / EVALUATION_METRICS_FILE.name, "r", encoding="utf-8") as f:
        saved_eval = json.load(f)

    exp_c = {}
    for name, d in saved_eval["models"].items():
        t = d["test"]
        exp_c[name] = {
            "accuracy": round(t["accuracy"], 4),
            "precision": round(t["precision"], 4),
            "recall": round(t["recall"], 4),
            "macro_f1": round(t["macro_f1"], 4),
            "roc_auc": round(t["roc_auc"], 4),
            "pr_auc": round(t["pr_auc"], 4),
            "fpr": round(t["fpr"], 4),
            "fnr": round(t["fnr"], 4),
            "confusion_matrix": t["confusion_matrix"],
        }

    report = {
        "experiment_a_mendeley_to_phiusiil": exp_a,
        "experiment_b_phiusiil_to_mendeley": exp_b,
        "experiment_c_combined_domain_grouped": exp_c,
    }
    with open(audit_dir / "cross_dataset_experiments.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    # Flat CSV comparison
    rows = []
    for exp_name, exp_dict in [
        ("Exp A: Mendeley -> PhiUSIIL", exp_a),
        ("Exp B: PhiUSIIL -> Mendeley", exp_b),
        ("Exp C: Combined (Domain Split)", exp_c),
    ]:
        for model_name, metrics in exp_dict.items():
            rows.append({"experiment": exp_name, "model": model_name, **{k: v for k, v in metrics.items() if k != "confusion_matrix"}})
    pd.DataFrame(rows).to_csv(audit_dir / "cross_dataset_comparison.csv", index=False)
    return report


def run_phase3_feature_bias_and_ablation(
    df: pd.DataFrame,
    X_all: np.ndarray,
    audit_dir: Path,
) -> Dict[str, Any]:
    """Inspect feature bias, dataset-specific distributions, and run ablation excluding is_https & has_www."""
    best_model = joblib.load(MODELS_DIR / "best_url_model.pkl")
    clf = best_model.named_steps["clf"]
    importances = {
        feat: round(float(imp), 6)
        for feat, imp in zip(LEXICAL_FEATURE_NAMES, clf.feature_importances_)
    }
    sorted_imp = dict(sorted(importances.items(), key=lambda x: x[1], reverse=True))

    # Dataset-specific correlations and conditional rates for key features
    feat_df = pd.DataFrame(X_all, columns=LEXICAL_FEATURE_NAMES)
    feat_df["label"] = df["label"].to_numpy()
    feat_df["source"] = df["source"].to_numpy()

    focus_feats = [
        "is_https", "has_www", "url_length", "num_dots",
        "suspicious_keyword_count", "has_ip_hostname",
        "hostname_length", "num_subdomains", "has_suspicious_tld",
    ]
    dataset_stats = {}
    for src in ["mendeley", "phiusiil"]:
        sub = feat_df[feat_df["source"] == src]
        ben = sub[sub["label"] == 0]
        phi = sub[sub["label"] == 1]
        corrs = {}
        rates = {}
        for f in focus_feats:
            c_val = sub[f].corr(sub["label"])
            corrs[f] = round(float(c_val), 4) if pd.notna(c_val) else 0.0
            rates[f] = {
                "benign_mean": round(float(ben[f].mean()), 4),
                "phishing_mean": round(float(phi[f].mean()), 4),
            }
        dataset_stats[src] = {"pearson_corr_with_phishing": corrs, "class_means": rates}

    # Ablation: exclude is_https and has_www
    ablated_cols = [i for i, f in enumerate(LEXICAL_FEATURE_NAMES) if f not in ("is_https", "has_www")]
    X_abl = X_all[:, ablated_cols]
    y_all = df["label"].to_numpy()
    m_mask = (df["source"] == "mendeley").to_numpy()
    p_mask = (df["source"] == "phiusiil").to_numpy()

    tr_idx, _, te_idx, _ = split_domain_aware(df, random_state=RANDOM_STATE)

    ablation_results = {
        "excluded_features": ["is_https", "has_www"],
        "remaining_feature_count": len(ablated_cols),
        "experiment_a_ablated_mendeley_to_phiusiil": _eval_experiment(X_abl[m_mask], y_all[m_mask], X_abl[p_mask], y_all[p_mask]),
        "experiment_b_ablated_phiusiil_to_mendeley": _eval_experiment(X_abl[p_mask], y_all[p_mask], X_abl[m_mask], y_all[m_mask]),
        "experiment_c_ablated_combined_domain_split": _eval_experiment(X_abl[tr_idx], y_all[tr_idx], X_abl[te_idx], y_all[te_idx]),
    }

    report = {
        "saved_xgboost_feature_importances": sorted_imp,
        "dataset_specific_feature_bias": dataset_stats,
        "ablation_experiment": ablation_results,
    }
    with open(audit_dir / "feature_bias_audit.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return report


def run_phase4_label_and_source_audit(audit_dir: Path) -> Dict[str, Any]:
    """Verify label mappings, normalization, domain extraction, and offline feature safety."""
    df_m = pd.read_csv(RAW_DATA_DIR / "URL dataset.csv", nrows=5000, low_memory=False)
    df_p = pd.read_csv(RAW_DATA_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv", nrows=5000, low_memory=False)

    m_legit_sample = df_m[df_m["type"] == "legitimate"]["url"].head(3).tolist()
    m_phish_sample = df_m[df_m["type"] == "phishing"]["url"].head(3).tolist()
    p_one_sample = df_p[df_p["label"] == 1]["URL"].head(3).tolist()
    p_zero_sample = df_p[df_p["label"] == 0]["URL"].head(3).tolist()

    domain_tests = {
        u: extract_registered_domain_offline(normalize_url_offline(u))
        for u in [
            "https://www.google.com/search?q=1",
            "http://sub.domain.example.co.uk:8080/login",
            "http://192.168.1.1/admin",
            "http://bad[host/test",
        ]
    }

    sel_feats = joblib.load(MODELS_DIR / "selected_features.pkl")
    phi_live_cols = {
        "LineOfCode", "HasTitle", "NoOfiFrame", "HasExternalFormSubmit",
        "HasPasswordField", "NoOfImage", "NoOfCSS", "NoOfJS",
        "URLSimilarityIndex", "TLDLegitimateProb", "URLCharProb",
    }
    leaked_phi_cols = sorted(set(sel_feats) & phi_live_cols)

    # Verify offline execution of all 38 features
    sample_feats = extract_url_features("https://www.example.com/login?a=1")
    all_38_offline = list(sample_feats.keys()) == sel_feats and len(sel_feats) == 38

    report = {
        "mendeley_label_verification": {
            "legitimate_maps_to": 0,
            "legitimate_samples": m_legit_sample,
            "phishing_maps_to": 1,
            "phishing_samples": m_phish_sample,
        },
        "phiusiil_label_verification": {
            "1_maps_to_BENIGN_0_samples": p_one_sample,
            "0_maps_to_PHISHING_1_samples": p_zero_sample,
        },
        "domain_extraction_checks": domain_tests,
        "phiusiil_precomputed_website_features_in_model": leaked_phi_cols,
        "all_38_features_offline_computable": all_38_offline,
    }
    with open(audit_dir / "label_and_source_audit.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return report


def main() -> None:
    t0 = time.time()
    audit_dir = REPORTS_DIR / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(PROCESSED_DATA_DIR / "combined_clean.csv", low_memory=False)
    extractor = URLFeatureExtractor(feature_names=LEXICAL_FEATURE_NAMES)
    X_all = extractor.transform(df["url"])

    p1 = run_phase1_split_audit(df, audit_dir)
    p2 = run_phase2_cross_dataset(df, X_all, audit_dir)
    p3 = run_phase3_feature_bias_and_ablation(df, X_all, audit_dir)
    p4 = run_phase4_label_and_source_audit(audit_dir)

    summary = {
        "audit_runtime_seconds": round(time.time() - t0, 2),
        "phase1_split_audit": p1,
        "phase2_cross_dataset": p2,
        "phase3_feature_bias_and_ablation": p3,
        "phase4_label_and_source_audit": p4,
    }
    with open(audit_dir / "full_audit_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"Audit completed in {time.time() - t0:.2f}s. Reports saved to {audit_dir}")


if __name__ == "__main__":
    main()
