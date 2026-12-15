"""Documented incident risk scoring engine for ThreatFusion AI."""

from __future__ import annotations

from typing import Any, Dict, List


def classify_severity(risk_score: float) -> str:
    if risk_score >= 75.0:
        return "CRITICAL"
    if risk_score >= 50.0:
        return "HIGH"
    if risk_score >= 25.0:
        return "MEDIUM"
    return "LOW"


def calculate_incident_risk(
    events: List[Dict[str, Any]],
    confirmed_cross_module_matches: int,
) -> Dict[str, Any]:
    """Calculate an incident-level risk score using a transparent deterministic formula.

    Formula:
        base_risk = max(event.risk_score for event in events)
        cross_channel_bonus = 10.0 if confirmed_cross_module_matches > 0 else 0.0
        repeat_bonus = min(10.0, max(0, threat_event_count - 1) * 2.0)
        incident_risk = min(100.0, base_risk + cross_channel_bonus + repeat_bonus)
    """
    if not events:
        return {"risk_score": 0.0, "severity": "LOW", "methodology": "No events"}

    base_risk = max(float(e.get("risk_score", 0.0)) for e in events)
    threat_count = sum(1 for e in events if e.get("is_threat"))
    cross_bonus = 10.0 if confirmed_cross_module_matches > 0 else 0.0
    repeat_bonus = min(10.0, max(0, threat_count - 1) * 2.0)
    total = round(min(100.0, base_risk + cross_bonus + repeat_bonus), 2)

    methodology = (
        f"base_max_risk({base_risk:.2f}) + cross_channel_bonus({cross_bonus:.1f}) "
        f"+ repeat_threat_bonus({repeat_bonus:.1f}) = {total:.2f} (capped at 100.0)"
    )
    return {
        "risk_score": total,
        "severity": classify_severity(total),
        "methodology": methodology,
    }
