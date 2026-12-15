"""Incident lifecycle manager and Flask Blueprint (/api/intelligence/*)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from flask import Blueprint, jsonify, request

from integration.storage import db
from integration.threat_intelligence.correlation_engine import build_threat_graph, find_indicator_matches
from integration.threat_intelligence.event_normalizer import normalize_scan_event
from integration.threat_intelligence.indicator_extractor import extract_indicators
from integration.threat_intelligence.risk_engine import calculate_incident_risk

intel_bp = Blueprint("threat_intelligence", __name__)


def process_scan_for_intelligence(
    module: str,
    raw_input: Any,
    response_payload: Dict[str, Any],
    explainability: Dict[str, Any] | None = None,
    target_summary: str = "",
) -> Dict[str, Any]:
    """Ingest a real scan event into SQLite, extract IOCs, correlate, and manage incidents."""
    indicators = extract_indicators(module, raw_input, response_payload)
    event = normalize_scan_event(
        module=module,
        response_payload=response_payload,
        indicators=indicators,
        explainability=explainability,
        target_summary=target_summary,
    )

    # Upsert indicators
    for ind in indicators:
        db.upsert_indicator(
            ind_type=ind["type"],
            value=ind["value"],
            timestamp=event["timestamp"],
            risk_score=event["risk_score"],
            module=module,
        )

    existing_events = db.list_scan_events(limit=250)
    matches = find_indicator_matches(event, existing_events)
    confirmed_matches = [m for m in matches if m["relationship_type"] == "CONFIRMED"]
    cross_module_confirmed = sum(1 for m in confirmed_matches if m["cross_module"])

    incident = None
    # Link to existing incident if a confirmed match already belongs to one
    target_inc_id = next((m["existing_incident_id"] for m in confirmed_matches if m.get("existing_incident_id")), None)
    if target_inc_id:
        incident = db.get_incident(target_inc_id)

    if incident is not None:
        if event["event_id"] not in incident["event_ids"]:
            incident["event_ids"].append(event["event_id"])
        for m in matches:
            incident["evidence"].append(m["reason"])
        existing_ind_keys = {(i["type"], i["value"]) for i in incident["indicators"]}
        for ind in indicators:
            if (ind["type"], ind["value"]) not in existing_ind_keys:
                incident["indicators"].append(ind)
                existing_ind_keys.add((ind["type"], ind["value"]))

        inc_events = [e for e in existing_events if e["event_id"] in incident["event_ids"]] + [event]
        risk_info = calculate_incident_risk(inc_events, confirmed_cross_module_matches=cross_module_confirmed + 1)
        incident["risk_score"] = risk_info["risk_score"]
        incident["severity"] = risk_info["severity"]
        incident["scoring_methodology"] = risk_info["methodology"]
        incident["updated_at"] = event["timestamp"]
        incident["summary"] = (
            f"Correlated incident across {len(set(e['module'] for e in inc_events))} module(s) "
            f"({len(incident['event_ids'])} event(s), {len(incident['indicators'])} indicator(s))."
        )
        event["incident_id"] = incident["incident_id"]
        db.save_incident(incident)

    elif event["is_threat"] or confirmed_matches:
        # Create a new incident for threat detections or confirmed cross-event indicator matches
        inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        inc_events = [event]
        evidence = [event["summary"]] + [m["reason"] for m in matches]
        # Include matched prior event IDs if they weren't in an incident yet
        event_ids = [event["event_id"]]
        for m in confirmed_matches:
            if m["source_event_id"] not in event_ids:
                event_ids.append(m["source_event_id"])
                prev_ev = next((e for e in existing_events if e["event_id"] == m["source_event_id"]), None)
                if prev_ev:
                    inc_events.append(prev_ev)
                    prev_ev["incident_id"] = inc_id
                    db.save_scan_event(prev_ev)

        risk_info = calculate_incident_risk(inc_events, confirmed_cross_module_matches=cross_module_confirmed)
        title = (
            f"Cross-Channel Correlated Threat ({', '.join(sorted(set(e['module'].upper() for e in inc_events)))})"
            if cross_module_confirmed > 0
            else f"{module.upper()} Threat Detection ({event['prediction']})"
        )
        incident = {
            "incident_id": inc_id,
            "title": title,
            "severity": risk_info["severity"],
            "risk_score": risk_info["risk_score"],
            "status": "OPEN",
            "created_at": event["timestamp"],
            "updated_at": event["timestamp"],
            "summary": (
                f"Incident generated from {len(event_ids)} event(s) with "
                f"{len(indicators)} extracted indicator(s)."
            ),
            "scoring_methodology": risk_info["methodology"],
            "evidence": evidence,
            "event_ids": event_ids,
            "indicators": indicators,
        }
        event["incident_id"] = inc_id
        db.save_incident(incident)

    db.save_scan_event(event)
    return {
        "event": event,
        "incident": incident,
        "matches": matches,
    }


@intel_bp.route("/api/intelligence/overview", methods=["GET"])
def intelligence_overview():
    events = db.list_scan_events(limit=500)
    incidents = db.list_incidents(limit=200)
    indicators = db.list_indicators(limit=200)

    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for inc in incidents:
        sev = inc.get("severity", "LOW")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    module_stats = {}
    for mod in ("email", "url", "network"):
        m_evs = [e for e in events if e["module"] == mod]
        module_stats[mod] = {
            "total": len(m_evs),
            "threats": sum(1 for e in m_evs if e["is_threat"]),
            "safe": sum(1 for e in m_evs if not e["is_threat"]),
        }

    return jsonify(
        {
            "total_events": len(events),
            "total_threats": sum(1 for e in events if e["is_threat"]),
            "total_incidents": len(incidents),
            "active_incidents": sum(1 for i in incidents if i.get("status") != "RESOLVED"),
            "total_indicators": len(indicators),
            "severity_distribution": severity_counts,
            "module_stats": module_stats,
            "recent_events": events[:25],
            "recent_incidents": incidents[:15],
            "top_indicators": indicators[:15],
        }
    ), 200


@intel_bp.route("/api/intelligence/incidents", methods=["GET"])
def get_all_incidents():
    return jsonify({"incidents": db.list_incidents(limit=200)}), 200


@intel_bp.route("/api/intelligence/incidents/<incident_id>", methods=["GET"])
def get_single_incident(incident_id: str):
    inc = db.get_incident(incident_id)
    if not inc:
        return jsonify({"error": f"Incident '{incident_id}' not found."}), 404
    events = [e for e in db.list_scan_events(limit=500) if e["event_id"] in inc["event_ids"]]
    return jsonify({"incident": inc, "events": events}), 200


@intel_bp.route("/api/intelligence/incidents/<incident_id>/feedback", methods=["POST"])
def submit_incident_feedback(incident_id: str):
    inc = db.get_incident(incident_id)
    if not inc:
        return jsonify({"error": f"Incident '{incident_id}' not found."}), 404
    payload = request.get_json(silent=True) or {}
    verdict = str(payload.get("verdict", "")).strip()
    if verdict not in ("TRUE_POSITIVE", "FALSE_POSITIVE", "INVESTIGATING", "RESOLVED"):
        return jsonify({"error": "Invalid verdict."}), 400
    notes = str(payload.get("notes", ""))[:500]
    fb = {
        "feedback_id": f"FB-{uuid.uuid4().hex[:8].upper()}",
        "incident_id": incident_id,
        "verdict": verdict,
        "notes": notes,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    db.save_feedback(fb)
    if verdict in ("INVESTIGATING", "RESOLVED"):
        inc["status"] = verdict
        inc["updated_at"] = fb["created_at"]
        db.save_incident(inc)
    return jsonify({"status": "saved", "feedback": fb, "incident": inc}), 200


@intel_bp.route("/api/intelligence/correlate", methods=["POST"])
def correlate_indicator_or_events():
    """Correlate a submitted indicator or event IDs against stored scan events."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON payload required."}), 400

    events = db.list_scan_events(limit=500)
    indicator_val = str(payload.get("indicator", "")).strip().lower()
    if indicator_val:
        matching = [
            e
            for e in events
            if any(ind["value"].lower() == indicator_val or indicator_val in ind["value"].lower() for ind in e.get("indicators", []))
        ]
        return jsonify({"indicator": indicator_val, "matched_events": matching, "count": len(matching)}), 200

    return jsonify({"error": "Provide 'indicator' string to correlate."}), 400


@intel_bp.route("/api/intelligence/graph", methods=["GET"])
def get_threat_graph():
    module_filter = request.args.get("module", "all")
    severity_filter = request.args.get("severity", "all")
    events = db.list_scan_events(limit=150)
    incidents = db.list_incidents(limit=100)
    graph = build_threat_graph(events, incidents, module_filter=module_filter, severity_filter=severity_filter)
    return jsonify(graph), 200
