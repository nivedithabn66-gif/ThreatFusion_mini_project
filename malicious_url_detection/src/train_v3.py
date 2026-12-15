"""Train and validate URL Detection V3 (domain-aware brand features) vs V2."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from preprocessing.feature_engineering import LEXICAL_FEATURE_NAMES_V3, URLFeatureExtractor
from src.config import MODELS_DIR, PROCESSED_DATA_DIR, RANDOM_STATE, REPORTS_DIR
from src.train import split_domain_aware


def _eval_metrics(y_true: np.ndarray, probs: np.ndarray, th: float, https_mask: np.ndarray, brand_imp_mask: np.ndarray) -> Dict[str, Any]:
    pred = (probs >= th).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    https_benign = int(((y_true == 0) & https_mask).sum())
    https_fp = int(((pred == 1) & (y_true == 0) & https_mask).sum())
    imp_pos = int(((y_true == 1) & brand_imp_mask).sum())
    imp_tp = int(((pred == 1) & (y_true == 1) & brand_imp_mask).sum())
    return {
        "threshold": th,
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 4),
        "fpr": round(float(fp / max(fp + tn, 1)), 4),
        "fnr": round(float(fn / max(fn + tp, 1)), 4),
        "https_benign_fpr": round(float(https_fp / max(https_benign, 1)), 4),
        "https_fp_count": https_fp,
        "https_benign_count": https_benign,
        "brand_impersonation_recall": round(float(imp_tp / max(imp_pos, 1)), 4),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def main() -> None:
    df = pd.read_csv(PROCESSED_DATA_DIR / "combined_clean.csv", low_memory=False)
    train_idx, val_idx, test_idx, split_info = split_domain_aware(df, random_state=RANDOM_STATE)

    extractor_v3 = URLFeatureExtractor(feature_names=LEXICAL_FEATURE_NAMES_V3)
    X_all = extractor_v3.transform(df["url"])
    y_all = df["label"].to_numpy()

    X_train, y_train = X_all[train_idx], y_all[train_idx]
    X_val, y_val = X_all[val_idx], y_all[val_idx]

    pipe_v3 = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            (
                "clf",
                LogisticRegression(
                    C=0.25,
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )
    pipe_v3.fit(X_train, y_train)
    val_probs_v3 = pipe_v3.predict_proba(X_val)[:, 1]

    https_idx = LEXICAL_FEATURE_NAMES_V3.index("is_https")
    imp_idx = LEXICAL_FEATURE_NAMES_V3.index("brand_impersonation_hostname")
    https_mask_val = X_val[:, https_idx] == 1
    imp_mask_val = X_val[:, imp_idx] >= 1

    # Compare against V2 on exact same validation split
    v2_dir = MODELS_DIR / "v2"
    v2_model = joblib.load(v2_dir / "best_url_model_v2.pkl")
    v2_ext = joblib.load(v2_dir / "url_feature_extractor_v2.pkl")
    X_val_v2 = v2_ext.transform(df.iloc[val_idx]["url"])
    val_probs_v2 = v2_model.predict_proba(X_val_v2)[:, 1]

    v2_val_050 = _eval_metrics(y_val, val_probs_v2, 0.50, https_mask_val, imp_mask_val)
    v3_val_050 = _eval_metrics(y_val, val_probs_v3, 0.50, https_mask_val, imp_mask_val)
    v3_val_070 = _eval_metrics(y_val, val_probs_v3, 0.70, https_mask_val, imp_mask_val)

    # Probe controlled test cases
    probes = [
        "https://web.whatsapp.com/",
        "https://www.google.com/",
        "https://www.youtube.com/",
        "https://github.com/",
        "https://www.microsoft.com/",
        "https://www.amazon.in/",
        "https://whatsapp-account-verification.example/login",
        "https://example.com/whatsapp/login",
        "https://example.com/?redirect=whatsapp",
        "http://192.168.1.20/paypal-login-verify/secure/account.php",
    ]
    X_probe = extractor_v3.transform(probes)
    p_probe = pipe_v3.predict_proba(X_probe)[:, 1]
    probe_out = [{"url": u, "risk_score": round(float(p * 100), 2)} for u, p in zip(probes, p_probe)]

    # Save V3 artifacts separately
    v3_dir = MODELS_DIR / "v3"
    v3_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe_v3, v3_dir / "best_url_model_v3.pkl")
    joblib.dump(extractor_v3, v3_dir / "url_feature_extractor_v3.pkl")
    joblib.dump(list(LEXICAL_FEATURE_NAMES_V3), v3_dir / "selected_features_v3.pkl")
    joblib.dump({0: "BENIGN", 1: "PHISHING"}, v3_dir / "label_mapping_v3.pkl")

    cfg_v3 = {
        "experiment": "Exp_V3_DomainAwareBrand39",
        "best_model_name": "Logistic Regression",
        "model_version": "url_v3_lr",
        "n_features": len(LEXICAL_FEATURE_NAMES_V3),
        "selected_features": list(LEXICAL_FEATURE_NAMES_V3),
        "risk_thresholds": {
            "benign_max": 0.40,
            "uncertain_max": 0.70,
            "decision_threshold": 0.70,
            "low_max": 40.0,
            "medium_max": 70.0,
            "high_max": 75.0,
        },
        "random_state": RANDOM_STATE,
        "split_info": split_info,
    }
    (v3_dir / "model_config_v3.json").write_text(json.dumps(cfg_v3, indent=2), encoding="utf-8")

    rep_dir = REPORTS_DIR / "v3"
    rep_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "v2_validation_at_0.50": v2_val_050,
        "v3_validation_at_0.50": v3_val_050,
        "v3_validation_at_0.70": v3_val_070,
        "probe_predictions": probe_out,
    }
    (rep_dir / "v3_validation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
