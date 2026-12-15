"""Flask Blueprint for ThreatFusion Chrome Extension telemetry and false-positive reporting."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict
from urllib.parse import urlparse

from flask import Blueprint, jsonify, request

from integration.monitoring.event_manager import emit_scan_and_incident_updates
from integration.storage import db
from integration.threat_intelligence.incident_manager import process_scan_for_intelligence

extension_bp = Blueprint("chrome_extension", __name__)


@extension_bp.route("/api/extension/telemetry", methods=["POST"])
def ingest_browser_telemetry():
    """Ingest browser-level metadata (distinct from CIC-IDS2017 network sensor flows)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "error": "JSON payload required."}), 400

    dest_url = str(data.get("url", "")).strip()
    if not dest_url:
        return jsonify({"status": "error", "error": "Field 'url' is required."}), 400

    parsed = urlparse(dest_url)
    domain = (parsed.hostname or "").lower()
    category = str(data.get("category", "navigation")).strip()[:40]
    action = str(data.get("action", "observed")).strip()[:40]
    prediction = str(data.get("prediction", "UNVERIFIED")).strip().upper()
    risk_score = float(data.get("risk_score", 0.0) or 0.0)
    risk_score = max(0.0, min(100.0, risk_score))

    is_threat = prediction in {"PHISHING", "ATTACK", "MALICIOUS"}
    response_payload: Dict[str, Any] = {
        "module": "browser_telemetry",
        "prediction": prediction,
        "risk_score": risk_score,
        "confidence": None,
        "reasons": [
            f"Browser {category} event ({action}) for domain '{domain or 'unknown'}'.",
            "Browser metadata is stored separately from CIC-IDS2017 network-flow XGBoost telemetry.",
        ],
        "model_version": str(data.get("model_version", "browser_telemetry_v1")),
    }

    intel_res = process_scan_for_intelligence(
        module="browser_telemetry",
        raw_input={"url": dest_url, "domain": domain, "category": category, "action": action},
        response_payload=response_payload,
        explainability=None,
        target_summary=f"Browser {category}: {domain or dest_url[:80]}",
    )
    emit_scan_and_incident_updates(intel_res)

    return jsonify(
        {
            "status": "recorded",
            "event_id": intel_res["event"]["event_id"],
            "incident_id": (intel_res.get("incident") or {}).get("incident_id"),
            "is_threat": is_threat,
            "source": "chrome_extension",
        }
    ), 201


@extension_bp.route("/api/extension/false-positive", methods=["POST"])
def report_extension_false_positive():
    """Record an analyst/user false-positive report from the extension warning page."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "error": "JSON payload required."}), 400

    dest_url = str(data.get("url", "")).strip()
    if not dest_url:
        return jsonify({"status": "error", "error": "Field 'url' is required."}), 400

    notes = str(data.get("notes", ""))[:500]
    incident_id = str(data.get("incident_id") or "EXTENSION-FP")
    fb = {
        "feedback_id": f"EXTFB-{uuid.uuid4().hex[:8].upper()}",
        "incident_id": incident_id,
        "verdict": "FALSE_POSITIVE",
        "notes": f"[Extension FP] url={dest_url[:200]} {notes}".strip(),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    db.save_feedback(fb)
    return jsonify({"status": "saved", "feedback": fb}), 201
