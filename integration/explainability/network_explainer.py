"""Explainable AI for Network Intrusion Detection (SHAP TreeExplainer on XGBoost)."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
import pandas as pd
import shap

_SHAP_EXPLAINER_CACHE: Dict[int, shap.TreeExplainer] = {}


def _get_tree_explainer(xgb_model: Any) -> shap.TreeExplainer:
    key = id(xgb_model)
    if key not in _SHAP_EXPLAINER_CACHE:
        _SHAP_EXPLAINER_CACHE[key] = shap.TreeExplainer(xgb_model)
    return _SHAP_EXPLAINER_CACHE[key]


def explain_network_prediction(flow_dict: Dict[str, Any], artifacts: Dict[str, Any], top_k: int = 12) -> Dict[str, Any]:
    """Compute local SHAP feature contributions for a single CIC-IDS2017 network flow."""
    selected_features: List[str] = list(artifacts["selected_features"])
    pipeline = artifacts["pipeline"]
    cfg = artifacts.get("model_config", {})
    xgb_model = artifacts["xgb_binary"]

    # Normalize input column names by stripping whitespace
    norm_dict = {str(k).strip(): v for k, v in flow_dict.items()}
    row_vals = {f: norm_dict.get(f, np.nan) for f in selected_features}
    X_df = pd.DataFrame([row_vals])
    for col in selected_features:
        X_df[col] = pd.to_numeric(X_df[col], errors="coerce")
    X_df = X_df.replace([np.inf, -np.inf], np.nan)

    X_proc = pipeline.transform(X_df).astype(np.float32)
    explainer = _get_tree_explainer(xgb_model)
    shap_vals = explainer.shap_values(X_proc)

    # Handle binary SHAP array shape (1, n_features) or list
    if isinstance(shap_vals, list):
        sv = np.asarray(shap_vals[-1])[0]
    else:
        sv = np.asarray(shap_vals)[0]

    order = np.argsort(np.abs(sv))[::-1][:top_k]
    local_contribs: List[Dict[str, Any]] = []
    for idx in order:
        s_val = float(sv[idx])
        raw_v = X_df.iloc[0, idx]
        local_contribs.append(
            {
                "feature": selected_features[idx],
                "value": round(float(raw_v), 4) if pd.notna(raw_v) and np.isfinite(raw_v) else None,
                "contribution": round(s_val, 4),
                "direction": "increases_attack_risk" if s_val >= 0 else "decreases_attack_risk",
            }
        )

    importances = getattr(xgb_model, "feature_importances_", np.zeros(len(selected_features)))
    g_order = np.argsort(importances)[::-1][:8]
    global_top = [
        {"feature": selected_features[idx], "global_importance": round(float(importances[idx]), 4)}
        for idx in g_order
    ]

    model_ver = cfg.get("model_versions", {}).get("XGBoost", "network_xgb_v1")
    return {
        "module": "network",
        "method": "SHAP TreeExplainer (XGBoost)",
        "scope": "local_prediction_explanation",
        "model_version": model_ver,
        "top_features": local_contribs,
        "global_top_features": global_top,
        "uncertainty_note": "SHAP values explain log-odds margin relative to training background; model probabilities are uncalibrated.",
    }
