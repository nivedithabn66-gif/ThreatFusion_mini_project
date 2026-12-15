"""Event normalization across Email, URL, and Network detection modules."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

THREAT_PREDICTIONS = {"PHISHING", "ATTACK", "MALICIOUS", "INTRUSION"}


def normalize_scan_event(
    module: str,
    response_payload: Dict[str, Any],
    indicators: List[Dict[str, str]],
    explainability: Dict[str, Any] | None = None,
    target_summary: str = "",
) -> Dict[str, Any]:
    """Convert a module scan response into a canonical ThreatFusion SOC event."""
    now_iso = datetime.now(timezone.utc).isoformat()
    pred = str(response_payload.get("prediction", "UNKNOWN")).upper()
    is_threat = pred in THREAT_PREDICTIONS
    risk_score = float(response_payload.get("risk_score", 0.0))

    if module == "email":
        summary = f"Email scan classified as {pred} (risk {risk_score:.1f}/100)"
    elif module == "url":
        summary = f"URL scan ({target_summary or 'submitted URL'}) -> {pred} (risk {risk_score:.1f}/100)"
    else:
        atk = response_payload.get("attack_type")
        summary = f"Network scan -> {pred}" + (f" [{atk}]" if atk else "") + f" (risk {risk_score:.1f}/100)"

    return {
        "event_id": f"EVT-{uuid.uuid4().hex[:10].upper()}",
        "timestamp": now_iso,
        "module": module,
        "prediction": pred,
        "attack_type": response_payload.get("attack_type"),
        "risk_score": round(risk_score, 2),
        "confidence": response_payload.get("confidence"),
        "model_version": str(response_payload.get("model_version", "unknown")),
        "is_threat": is_threat,
        "summary": summary,
        "indicators": indicators,
        "explainability": explainability,
        "incident_id": None,
    }
