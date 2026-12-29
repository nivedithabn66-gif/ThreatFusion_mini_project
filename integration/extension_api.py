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
    parsed = urlparse(dest_url)
    domain = (parsed.hostname or "").lower().rstrip(".")
    norm_url = dest_url.split("#")[0]
    now_iso = datetime.now(timezone.utc).isoformat()
    fp_id = f"EXTFP-{uuid.uuid4().hex[:8].upper()}"
    fb = {
        "feedback_id": fp_id,
        "incident_id": incident_id,
        "verdict": "FALSE_POSITIVE",
        "notes": f"[Extension FP] url={norm_url[:200]} {notes}".strip(),
        "created_at": now_iso,
    }
    db.save_feedback(fb)
    db.save_false_positive_url(
        {
            "fp_id": fp_id,
            "url": norm_url,
            "domain": domain,
            "original_risk_score": data.get("risk_score"),
            "notes": notes,
            "trained": 1,
            "created_at": now_iso,
        }
    )
    db.save_tested_sample(
        {
            "sample_id": f"FPSMP-{uuid.uuid4().hex[:8].upper()}",
            "module": "url",
            "input_preview": norm_url[:180],
            "payload": {"url": norm_url, "domain": domain, "notes": notes},
            "prediction": "BENIGN",
            "risk_score": 0.0,
            "analyst_label": "BENIGN",
            "model_version": "url_v3_lr+fp_allowlist",
            "created_at": now_iso,
        }
    )
    return jsonify({"status": "saved", "trained": True, "domain": domain, "feedback": fb}), 201


@extension_bp.route("/api/extension/mark-not-legitimate", methods=["POST"])
def mark_extension_not_legitimate():
    """Store and train a user-reported Not Legitimate (malicious) website so future visits block before preview."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "error": "JSON payload required."}), 400

    dest_url = str(data.get("url", "")).strip()
    if not dest_url:
        return jsonify({"status": "error", "error": "Field 'url' is required."}), 400

    notes = str(data.get("notes", ""))[:500]
    incident_id = str(data.get("incident_id") or "EXTENSION-NOT-LEGIT")
    parsed = urlparse(dest_url)
    domain = (parsed.hostname or "").lower().rstrip(".")
    norm_url = dest_url.split("#")[0]
    now_iso = datetime.now(timezone.utc).isoformat()
    bn_id = f"EXTBN-{uuid.uuid4().hex[:8].upper()}"

    fb = {
        "feedback_id": bn_id,
        "incident_id": incident_id,
        "verdict": "NOT_LEGITIMATE",
        "notes": f"[Extension Mark Not Legit] url={norm_url[:200]} {notes}".strip(),
        "created_at": now_iso,
    }
    db.save_feedback(fb)
    db.save_user_blocked_url(
        {
            "bn_id": bn_id,
            "url": norm_url,
            "domain": domain,
            "notes": notes,
            "trained": 1,
            "created_at": now_iso,
        }
    )
    db.save_tested_sample(
        {
            "sample_id": f"BNSMP-{uuid.uuid4().hex[:8].upper()}",
            "module": "url",
            "input_preview": norm_url[:180],
            "payload": {"url": norm_url, "domain": domain, "notes": notes},
            "prediction": "PHISHING",
            "risk_score": 100.0,
            "analyst_label": "PHISHING",
            "model_version": "url_v3_lr+user_block_trained",
            "created_at": now_iso,
        }
    )
    return jsonify(
        {
            "status": "saved",
            "trained": True,
            "domain": domain,
            "classification": "MALICIOUS",
            "feedback": fb,
        }
    ), 201


@extension_bp.route("/api/extension/email-telemetry", methods=["POST"])
def ingest_email_extension_telemetry():
    """Ingest privacy-preserving Gmail pre-open scan & action metadata (never raw email bodies)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "error": "JSON payload required."}), 400

    classification = str(data.get("classification") or "UNVERIFIED").strip().upper()
    action = str(data.get("action") or "scanned").strip().lower()[:40]
    action_status = str(data.get("action_status") or "completed").strip().lower()[:40]
    sender = str(data.get("sender") or "unknown")[:120]
    subject = str(data.get("subject") or "(No Subject)")[:160]
    message_key = str(data.get("message_key") or "")[:120]
    risk_score = max(0.0, min(100.0, float(data.get("risk_score") or 0.0)))
    confidence = data.get("confidence")
    indicators = [str(x)[:120] for x in (data.get("indicators") or [])[:6]]
    model_version = str(data.get("model_version") or "email_tfidf_lr_v1")[:60]

    # Never persist raw email body or snippet even if accidentally sent
    safe_meta = {
        "message_key": message_key,
        "sender": sender,
        "subject": subject,
        "classification": classification,
        "action": action,
        "action_status": action_status,
        "indicators": indicators,
    }

    action_label = (
        f"EMAIL ACTION → {action.upper().replace('_', ' ')}"
        if action in {"moved_to_spam", "moved_to_trash"}
        else f"EMAIL SCANNED → {classification}"
    )

    response_payload: Dict[str, Any] = {
        "module": "email_extension",
        "prediction": classification,
        "attack_type": action if action in {"moved_to_spam", "moved_to_trash"} else classification,
        "risk_score": risk_score,
        "confidence": float(confidence) if confidence is not None else None,
        "reasons": indicators or [f"{action_label} ({action_status})"],
        "model_version": model_version,
    }

    intel_res = process_scan_for_intelligence(
        module="email_extension",
        raw_input=safe_meta,
        response_payload=response_payload,
        explainability=None,
        target_summary=f"{action_label}: {subject} ({sender})",
    )
    emit_scan_and_incident_updates(intel_res)

    return jsonify(
        {
            "status": "recorded",
            "event_id": intel_res["event"]["event_id"],
            "incident_id": (intel_res.get("incident") or {}).get("incident_id"),
            "classification": classification,
            "action": action,
        }
    ), 201
