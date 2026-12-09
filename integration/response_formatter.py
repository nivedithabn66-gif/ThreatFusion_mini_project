"""Response contract adapter for ThreatFusion AI unified backend.

Ensures all three detection modules (email, url, network) return the shared
ThreatFusion response contract without modifying module source files.

Note on semantics:
- risk_score: 0-100 scale (percentage-scaled uncalibrated classifier risk indicator).
- confidence: 0-1 uncalibrated classifier score, or None (null) for batch summaries.
"""

from __future__ import annotations

from typing import Any, Dict


def adapt_scan_response(data: Dict[str, Any], module_name: str) -> Dict[str, Any]:
    """Ensure a 200 OK scan response contains all 6 standard ThreatFusion contract keys."""
    if not isinstance(data, dict):
        return {
            "module": module_name,
            "prediction": "ERROR",
            "risk_score": 0,
            "confidence": None,
            "reasons": ["Unexpected response format"],
            "model_version": "unknown",
        }

    adapted = dict(data)
    adapted["module"] = module_name

    # If batch summary (e.g., network CSV scan or batch URL scan), ensure top-level 6 keys exist
    if "results" in adapted and isinstance(adapted["results"], list):
        results = adapted["results"]
        adapted["results"] = [adapt_scan_response(r, module_name) for r in results]
        if "prediction" not in adapted:
            preds = [r.get("prediction", "BENIGN") for r in adapted["results"]]
            if any(p in ("PHISHING", "ATTACK", "MALICIOUS", "INTRUSION") for p in preds):
                adapted["prediction"] = "PHISHING" if module_name in ("email", "url") else "ATTACK"
            else:
                adapted["prediction"] = "LEGITIMATE" if module_name == "email" else "BENIGN"
        if "risk_score" not in adapted:
            scores = [float(r.get("risk_score", 0.0)) for r in adapted["results"]]
            adapted["risk_score"] = round(max(scores), 2) if scores else 0.0
        if "confidence" not in adapted:
            adapted["confidence"] = None
        if "reasons" not in adapted:
            n_total = len(adapted["results"])
            n_flagged = sum(
                1 for r in adapted["results"] if r.get("prediction") in ("PHISHING", "ATTACK", "MALICIOUS", "INTRUSION")
            )
            adapted["reasons"] = [f"Scanned {n_total} record(s); {n_flagged} flagged as malicious"]
        if "model_version" not in adapted:
            adapted["model_version"] = (
                adapted["results"][0].get("model_version", "unknown") if adapted["results"] else "unknown"
            )
        return adapted

    # Single-record response normalization
    adapted.setdefault("prediction", "UNKNOWN")
    risk_val = adapted.get("risk_score", 0)
    adapted["risk_score"] = round(float(risk_val), 2) if risk_val is not None else 0.0

    conf_val = adapted.get("confidence", None)
    adapted["confidence"] = round(float(conf_val), 4) if isinstance(conf_val, (int, float)) else None

    reasons = adapted.get("reasons")
    if not isinstance(reasons, list):
        adapted["reasons"] = [str(reasons)] if reasons else []
    else:
        adapted["reasons"] = [str(r) for r in reasons]

    adapted["model_version"] = str(adapted.get("model_version", "unknown"))
    return adapted
