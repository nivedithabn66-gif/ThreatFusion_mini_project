"""Live SOC monitoring REST blueprint (/api/monitoring/*) + event dispatcher."""

from __future__ import annotations

from typing import Any, Dict

from flask import Blueprint, jsonify, request

from integration.monitoring.websocket_manager import broadcast_soc_event
from integration.storage import db

monitoring_bp = Blueprint("soc_monitoring", __name__)


def emit_scan_and_incident_updates(intel_result: Dict[str, Any]) -> None:
    """Broadcast newly recorded scan events and incidents to live SocketIO clients."""
    ev = intel_result.get("event")
    inc = intel_result.get("incident")
    if ev:
        broadcast_soc_event("soc:new_scan", ev)
    if inc:
        broadcast_soc_event("soc:incident_update", inc)


@monitoring_bp.route("/api/monitoring/feed", methods=["GET"])
def get_monitoring_feed():
    module_filter = request.args.get("module", "all")
    severity_filter = request.args.get("severity", "all")
    events = db.list_scan_events(limit=100, module=None if module_filter == "all" else module_filter)

    if severity_filter != "all":
        sev_up = severity_filter.upper()
        filtered = []
        for e in events:
            r = float(e.get("risk_score", 0.0))
            sev = "CRITICAL" if r >= 75 else "HIGH" if r >= 50 else "MEDIUM" if r >= 25 else "LOW"
            if sev == sev_up:
                filtered.append(e)
        events = filtered

    return jsonify({"events": events, "count": len(events), "source": "submitted_scan_events"}), 200


@monitoring_bp.route("/api/monitoring/email-summary", methods=["GET"])
def get_email_security_summary():
    """Return real-time email security counts and recent activity from SQLite scan_events."""
    email_events = db.list_scan_events(limit=200, module="email")
    ext_events = db.list_scan_events(limit=200, module="email_extension")
    combined = sorted(
        email_events + ext_events,
        key=lambda e: str(e.get("timestamp") or ""),
        reverse=True,
    )

    counts = {
        "total_emails_scanned": 0,
        "genuine_emails": 0,
        "phishing_emails": 0,
        "spam_emails": 0,
        "fraud_indicators": 0,
        "suspicious_emails": 0,
        "moved_to_spam": 0,
        "moved_to_trash": 0,
        "unverified_emails": 0,
    }
    for e in combined:
        pred = str(e.get("prediction") or "").upper()
        atk = str(e.get("attack_type") or "").lower()
        if atk == "moved_to_spam":
            counts["moved_to_spam"] += 1
            continue
        if atk == "moved_to_trash":
            counts["moved_to_trash"] += 1
            continue
        counts["total_emails_scanned"] += 1
        if pred in {"GENUINE", "LEGITIMATE", "BENIGN", "SAFE"}:
            counts["genuine_emails"] += 1
        elif pred in {"PHISHING", "MALICIOUS"}:
            counts["phishing_emails"] += 1
        elif pred == "SPAM":
            counts["spam_emails"] += 1
        elif pred == "FRAUDULENT":
            counts["fraud_indicators"] += 1
        elif pred in {"SUSPICIOUS", "MISLEADING"}:
            counts["suspicious_emails"] += 1
        else:
            counts["unverified_emails"] += 1

    return jsonify(
        {
            "summary": counts,
            "recent_activity": combined[:20],
            "source": "submitted_scan_events",
        }
    ), 200
