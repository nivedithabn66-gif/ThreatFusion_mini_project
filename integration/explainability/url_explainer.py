"""Explainable AI for Malicious URL Detection V2 (Scaled Lexical Feature * LR Coefficient)."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np


def explain_url_prediction(url: str, artifacts: Dict[str, Any], top_k: int = 12) -> Dict[str, Any]:
    """Compute exact local standardized feature contributions for URL LogisticRegression V2."""
    pipe = artifacts["model"]
    extractor = artifacts["extractor"]
    feature_names: List[str] = list(artifacts["selected_features"])
    cfg = artifacts.get("model_config", {})

    X_raw = extractor.transform([url.strip()])
    X_imp = pipe.named_steps["imputer"].transform(X_raw)
    X_scaled = pipe.named_steps["scaler"].transform(X_imp)
    clf = pipe.named_steps["clf"]

    contribs = clf.coef_[0] * X_scaled[0]
    order = np.argsort(np.abs(contribs))[::-1][:top_k]

    local_contribs: List[Dict[str, Any]] = []
    for idx in order:
        c_val = float(contribs[idx])
        local_contribs.append(
            {
                "feature": feature_names[idx],
                "value": round(float(X_raw[0, idx]), 4),
                "contribution": round(c_val, 4),
                "direction": "increases_phishing_risk" if c_val >= 0 else "decreases_phishing_risk",
            }
        )

    g_order = np.argsort(np.abs(clf.coef_[0]))[::-1][:8]
    global_top = [
        {"feature": feature_names[idx], "global_weight": round(float(clf.coef_[0][idx]), 4)}
        for idx in g_order
    ]

    return {
        "module": "url",
        "method": "Standardized Lexical Feature * LogisticRegression Coefficient",
        "scope": "local_prediction_explanation",
        "model_version": cfg.get("model_version", "url_v2_lr"),
        "top_features": local_contribs,
        "global_top_features": global_top,
        "uncertainty_note": "Scores are uncalibrated classifier outputs. V2 excludes 'has_www' to reduce collection-artifact false positives.",
    }
