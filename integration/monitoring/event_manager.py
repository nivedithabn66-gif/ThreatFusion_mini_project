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
