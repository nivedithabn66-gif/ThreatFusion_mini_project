"""Explainable AI for Email Phishing Detection (TF-IDF + LogisticRegression local contributions)."""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List

import numpy as np

HTML_TAG_RE = re.compile(r"<[^>]+>")
MULTI_WS_RE = re.compile(r"\s+")
SPACED_PUNCT_RE = re.compile(r"\s+([.,:;!?])")


def _normalize_text(text: str) -> str:
    cleaned = html.unescape(text)
    cleaned = HTML_TAG_RE.sub(" ", cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = SPACED_PUNCT_RE.sub(r"\1", cleaned)
    return MULTI_WS_RE.sub(" ", cleaned).strip().lower()


def explain_email_prediction(email_text: str, artifacts: Dict[str, Any], top_k: int = 12) -> Dict[str, Any]:
    """Compute exact local TF-IDF * LR coefficient contributions for an email."""
    model = artifacts["model"]
    vectorizer = artifacts["vectorizer"]
    cfg = artifacts.get("model_config", {})

    norm = _normalize_text(email_text)
    X_vec = vectorizer.transform([norm])
    feature_names = vectorizer.get_feature_names_out()
    nonzero_idx = X_vec.nonzero()[1]

    local_contribs: List[Dict[str, Any]] = []
    if len(nonzero_idx) > 0 and hasattr(model, "coef_"):
        coefs = model.coef_[0]
        vals = X_vec[0, nonzero_idx].toarray().ravel()
        contribs = coefs[nonzero_idx] * vals
        order = np.argsort(np.abs(contribs))[::-1][:top_k]
        for pos in order:
            idx = nonzero_idx[pos]
            c_val = float(contribs[pos])
            local_contribs.append(
                {
                    "feature": str(feature_names[idx]),
                    "value": round(float(vals[pos]), 4),
                    "contribution": round(c_val, 4),
                    "direction": "increases_phishing_risk" if c_val >= 0 else "decreases_phishing_risk",
                }
            )

    global_top: List[Dict[str, Any]] = []
    if hasattr(model, "coef_"):
        coefs = model.coef_[0]
        g_order = np.argsort(np.abs(coefs))[::-1][:8]
        for idx in g_order:
            global_top.append({"feature": str(feature_names[idx]), "global_weight": round(float(coefs[idx]), 4)})

    return {
        "module": "email",
        "method": "TF-IDF + LogisticRegression Local Linear Contribution",
        "scope": "local_prediction_explanation",
        "model_version": cfg.get("model_version", "email_tfidf_lr_v1"),
        "top_features": local_contribs,
        "global_top_features": global_top,
        "uncertainty_note": "Model scores are uncalibrated and reflect training distribution log-odds, not guaranteed compromise probabilities.",
    }
