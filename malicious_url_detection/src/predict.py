"""Offline inference and risk scoring module for ThreatFusion AI Malicious URL Detection."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlsplit

import joblib
import numpy as np

from preprocessing.data_cleaning import normalize_url_offline
from preprocessing.feature_engineering import extract_url_features_v3
from src.config import (
    BEST_MODEL_FILE,
    DEFAULT_RISK_THRESHOLDS,
    FEATURE_EXTRACTOR_FILE,
    LABEL_MAPPING_FILE,
    MODEL_CONFIG_FILE,
    MODELS_DIR,
    SELECTED_FEATURES_FILE,
)

_ARTIFACT_CACHE: Dict[str, Dict[str, Any]] = {}


def resolve_active_models_dir(models_dir: Optional[Union[Path, str]] = None) -> Path:
    """Resolve active models directory, preferring V3, then V2, then V1."""
    if models_dir is not None:
        return Path(models_dir).resolve()
    v3_dir = MODELS_DIR / "v3"
    if (v3_dir / "best_url_model_v3.pkl").exists():
        return v3_dir.resolve()
    v2_dir = MODELS_DIR / "v2"
    if (v2_dir / "best_url_model_v2.pkl").exists():
        return v2_dir.resolve()
    return MODELS_DIR.resolve()


def load_artifacts(models_dir: Optional[Union[Path, str]] = None, force_reload: bool = False) -> Dict[str, Any]:
    """Load persisted URL model (V3, V2, or V1), feature extractor, feature list, and config."""
    m_dir = resolve_active_models_dir(models_dir)
    cache_key = str(m_dir)
    if not force_reload and cache_key in _ARTIFACT_CACHE:
        return _ARTIFACT_CACHE[cache_key]

    is_v3 = (m_dir / "best_url_model_v3.pkl").exists()
    is_v2 = (m_dir / "best_url_model_v2.pkl").exists()
    if is_v3:
        file_map = {
            "model": "best_url_model_v3.pkl",
            "extractor": "url_feature_extractor_v3.pkl",
            "selected_features": "selected_features_v3.pkl",
            "label_mapping": "label_mapping_v3.pkl",
            "model_config": "model_config_v3.json",
        }
    elif is_v2:
        file_map = {
            "model": "best_url_model_v2.pkl",
            "extractor": "url_feature_extractor_v2.pkl",
            "selected_features": "selected_features_v2.pkl",
            "label_mapping": "label_mapping_v2.pkl",
            "model_config": "model_config_v2.json",
        }
    else:
        file_map = {
            "model": BEST_MODEL_FILE.name,
            "extractor": FEATURE_EXTRACTOR_FILE.name,
            "selected_features": SELECTED_FEATURES_FILE.name,
            "label_mapping": LABEL_MAPPING_FILE.name,
            "model_config": MODEL_CONFIG_FILE.name,
        }

    for fname in file_map.values():
        fpath = m_dir / fname
        if not fpath.exists():
            raise FileNotFoundError(f"Required URL model artifact missing: {fpath}. Run src/train.py or src/train_v2.py first.")

    with open(m_dir / file_map["model_config"], "r", encoding="utf-8") as f:
        model_config = json.load(f)

    artifacts = {
        "model": joblib.load(m_dir / file_map["model"]),
        "extractor": joblib.load(m_dir / file_map["extractor"]),
        "selected_features": joblib.load(m_dir / file_map["selected_features"]),
        "label_mapping": joblib.load(m_dir / file_map["label_mapping"]),
        "model_config": model_config,
    }
    _ARTIFACT_CACHE[cache_key] = artifacts
    return artifacts


def validate_url_input(url: Any) -> str:
    """Validate and normalize a URL string offline without making network requests."""
    if not isinstance(url, str):
        raise TypeError("URL input must be a string.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL input cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL input cannot contain whitespace.")

    parse_target = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urlsplit(parse_target)
    if not parsed.hostname or ("." not in parsed.hostname and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parsed.hostname)):
        raise ValueError(f"Invalid URL hostname: '{cleaned}'.")

    return normalize_url_offline(cleaned)


def _generate_reasons(prediction: str, feats: Dict[str, float]) -> List[str]:
    """Generate grounded lexical reasons from the actual extracted URL features."""
    reasons: List[str] = []
    if feats.get("has_ip_hostname", 0) == 1:
        reasons.append("Hostname is a raw IP address")
    if feats.get("url_length", 0) > 75:
        reasons.append(f"Unusually long URL ({int(feats['url_length'])} characters)")
    if feats.get("num_subdomains", 0) >= 3:
        reasons.append(f"Suspicious hostname structure ({int(feats['num_subdomains'])} subdomains)")
    if feats.get("has_punycode", 0) == 1:
        reasons.append("Internationalized punycode domain (xn--) detected")
    if feats.get("suspicious_keyword_count", 0) >= 1:
        reasons.append(f"Contains {int(feats['suspicious_keyword_count'])} suspicious phishing keyword(s)")
    if feats.get("brand_impersonation_hostname", 0) >= 1:
        reasons.append("Brand keyword appears in non-brand hostname (possible impersonation)")
    if feats.get("brand_in_path", 0) >= 1:
        reasons.append("Brand keyword appears in URL path")
    if feats.get("brand_in_query", 0) >= 1:
        reasons.append("Brand keyword appears in query parameter")
    if feats.get("has_suspicious_tld", 0) == 1:
        reasons.append("Uses a high-risk top-level domain")
    if feats.get("num_at_symbols", 0) >= 1:
        reasons.append("Contains '@' symbol in URL")
    if feats.get("has_shortener", 0) == 1:
        reasons.append("Uses a URL shortener domain")
    if feats.get("is_https", 1) == 0 and prediction == "PHISHING":
        reasons.append("Non-HTTPS scheme")

    if not reasons:
        if prediction == "PHISHING":
            reasons.append("Lexical character distribution matches phishing patterns")
        elif prediction == "UNCERTAIN":
            reasons.append("Borderline or auth-keyword lexical score without secondary phishing indicators; proceed with caution")
        else:
            reasons.append("No strong phishing indicators detected")
    return reasons


def _has_secondary_phishing_evidence(feats: Dict[str, float]) -> bool:
    """Return True if independent structural, impersonation, or obfuscation evidence exists beyond a bare auth keyword."""
    return any(
        [
            feats.get("is_https", 1) == 0,
            feats.get("has_ip_hostname", 0) == 1,
            feats.get("has_punycode", 0) == 1,
            feats.get("has_suspicious_tld", 0) == 1,
            feats.get("has_shortener", 0) == 1,
            feats.get("num_at_symbols", 0) >= 1,
            feats.get("num_hyphens", 0) >= 1,
            feats.get("num_subdomains", 0) >= 2,
            feats.get("brand_in_path", 0) >= 1,
            feats.get("brand_in_query", 0) >= 1,
            feats.get("url_length", 0) > 60,
        ]
    )


def predict_url(
    url: Union[str, List[str]],
    models_dir: Optional[Union[Path, str]] = None,
    decision_threshold: Optional[float] = None,
) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
    """Predict whether a URL (or list of URLs) is BENIGN or PHISHING using offline lexical features.

    Returns the common ThreatFusion AI JSON contract:
        {
            "module": "url",
            "prediction": "BENIGN" | "PHISHING",
            "risk_score": float (0-100),
            "confidence": float (0-1, uncalibrated model score),
            "reasons": list[str],
            "model_version": str,
        }
    """
    is_batch = isinstance(url, list)
    if is_batch:
        if not url:
            raise ValueError("URL list cannot be empty.")
        normalized_urls = [validate_url_input(u) for u in url]
    else:
        normalized_urls = [validate_url_input(url)]

    artifacts = load_artifacts(models_dir=models_dir)
    model = artifacts["model"]
    extractor = artifacts["extractor"]
    config = artifacts["model_config"]
    model_version = str(config.get("model_version", "url_model_v1"))
    risk_cfg = config.get("risk_thresholds", DEFAULT_RISK_THRESHOLDS)
    threshold = float(
        decision_threshold
        if decision_threshold is not None
        else risk_cfg.get("decision_threshold", 0.70)
    )
    is_three_state = "benign_max" in risk_cfg and decision_threshold is None
    benign_max = float(risk_cfg.get("benign_max", threshold)) if is_three_state else threshold

    X = extractor.transform(normalized_urls)
    classes_list = list(model.classes_)
    pos_idx = classes_list.index(1) if 1 in classes_list else -1
    probs = model.predict_proba(X)[:, pos_idx]

    outputs: List[Dict[str, Any]] = []
    for norm_u, p_phish in zip(normalized_urls, probs):
        p_val = float(p_phish)
        feats = extract_url_features_v3(norm_u)
        if p_val >= threshold:
            if is_three_state and not _has_secondary_phishing_evidence(feats):
                prediction = "UNCERTAIN"
            else:
                prediction = "PHISHING"
        elif p_val < benign_max:
            prediction = "BENIGN"
        else:
            prediction = "UNCERTAIN"
        risk_score = round(p_val * 100.0, 2)
        confidence = round(float(max(p_val, 1.0 - p_val)), 4)
        reasons = _generate_reasons(prediction, feats)

        outputs.append(
            {
                "module": "url",
                "prediction": prediction,
                "risk_score": risk_score,
                "confidence": confidence,
                "reasons": reasons,
                "model_version": model_version,
            }
        )

    return outputs if is_batch else outputs[0]
