"""Inference and risk scoring module for ThreatFusion AI Email Phishing Detection."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import joblib
import numpy as np

from src.preprocessing import normalize_email_text

MODULE_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = MODULE_DIR / "models"

_ARTIFACT_CACHE: Dict[str, Dict[str, Any]] = {}

PHISHING_INDICATOR_WORDS = (
    "verify",
    "password",
    "account",
    "login",
    "urgent",
    "suspend",
    "click",
    "confirm",
    "security",
    "bank",
    "update",
    "credential",
)


def load_artifacts(models_dir: Optional[Union[Path, str]] = None, force_reload: bool = False) -> Dict[str, Any]:
    """Load saved email classifier, TF-IDF vectorizer, and model configuration."""
    m_dir = Path(models_dir or MODELS_DIR).resolve()
    cache_key = str(m_dir)
    if not force_reload and cache_key in _ARTIFACT_CACHE:
        return _ARTIFACT_CACHE[cache_key]

    required = ["best_email_model.pkl", "tfidf_vectorizer.pkl", "model_config.json"]
    for fname in required:
        fpath = m_dir / fname
        if not fpath.exists():
            raise FileNotFoundError(f"Required email artifact missing: {fpath}. Run src/train.py first.")

    with open(m_dir / "model_config.json", "r", encoding="utf-8") as f:
        model_config = json.load(f)

    artifacts = {
        "model": joblib.load(m_dir / "best_email_model.pkl"),
        "vectorizer": joblib.load(m_dir / "tfidf_vectorizer.pkl"),
        "model_config": model_config,
    }
    _ARTIFACT_CACHE[cache_key] = artifacts
    return artifacts


def _extract_reasons(
    prediction: str,
    normalized_text: str,
    vectorizer: Any,
    model: Any,
    X_vec: Any,
) -> List[str]:
    """Generate grounded reasons from lexical indicators and top contributing TF-IDF tokens."""
    reasons: List[str] = []

    if re.search(r"https?://|www\.", normalized_text):
        reasons.append("Email contains embedded URL(s)")

    hits = [kw for kw in PHISHING_INDICATOR_WORDS if re.search(rf"\b{kw}\b", normalized_text)]
    if hits and prediction == "PHISHING":
        reasons.append(f"Contains phishing-associated terms: {', '.join(hits[:4])}")

    # Top contributing TF-IDF tokens present in this email
    feature_names = np.array(vectorizer.get_feature_names_out())
    nonzero_idx = X_vec.nonzero()[1]
    if len(nonzero_idx) > 0:
        if hasattr(model, "coef_"):
            weights = model.coef_[0][nonzero_idx] * X_vec[0, nonzero_idx].toarray().ravel()
            order = np.argsort(weights)[::-1] if prediction == "PHISHING" else np.argsort(weights)
            top_tokens = [str(feature_names[nonzero_idx[i]]) for i in order[:3]]
            if top_tokens:
                reasons.append(f"Top weighted TF-IDF terms: {', '.join(top_tokens)}")
        elif hasattr(model, "feature_log_prob_"):
            log_diff = (model.feature_log_prob_[1][nonzero_idx] - model.feature_log_prob_[0][nonzero_idx]) * X_vec[0, nonzero_idx].toarray().ravel()
            order = np.argsort(log_diff)[::-1] if prediction == "PHISHING" else np.argsort(log_diff)
            top_tokens = [str(feature_names[nonzero_idx[i]]) for i in order[:3]]
            if top_tokens:
                reasons.append(f"Top weighted TF-IDF terms: {', '.join(top_tokens)}")

    if not reasons:
        reasons.append(
            "Text pattern matches phishing indicators" if prediction == "PHISHING" else "No strong phishing indicators detected"
        )
    return reasons


def predict_email(
    email_text: str,
    models_dir: Optional[Union[Path, str]] = None,
    decision_threshold: Optional[float] = None,
) -> Dict[str, Any]:
    """Classify an email string as PHISHING or LEGITIMATE.

    Note: risk_score and confidence reflect uncalibrated classifier scores,
    not calibrated real-world probabilities of compromise.
    """
    if not isinstance(email_text, str):
        raise TypeError("email_text must be a string.")
    normalized = normalize_email_text(email_text)
    if not normalized:
        raise ValueError("email_text cannot be empty or whitespace-only.")

    artifacts = load_artifacts(models_dir=models_dir)
    model = artifacts["model"]
    vectorizer = artifacts["vectorizer"]
    config = artifacts["model_config"]

    model_version = str(config.get("model_version", "email_tfidf_lr_v1"))
    threshold = float(
        decision_threshold
        if decision_threshold is not None
        else config.get("risk_thresholds", {}).get("decision_threshold", 0.50)
    )

    X_vec = vectorizer.transform([normalized])
    classes_list = list(model.classes_)
    pos_idx = classes_list.index(1) if 1 in classes_list else -1
    p_phish = float(model.predict_proba(X_vec)[0, pos_idx])

    prediction = "PHISHING" if p_phish >= threshold else "LEGITIMATE"
    risk_score = round(p_phish * 100.0, 2)
    confidence = round(float(max(p_phish, 1.0 - p_phish)), 4)
    reasons = _extract_reasons(prediction, normalized, vectorizer, model, X_vec)

    return {
        "module": "email",
        "prediction": prediction,
        "risk_score": risk_score,
        "confidence": confidence,
        "reasons": reasons,
        "model_version": model_version,
    }
