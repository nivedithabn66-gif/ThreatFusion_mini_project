"""AI Security Copilot service with optional LLM API and grounded fallback mode."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Dict, List

from flask import Blueprint, jsonify, request

from integration.copilot.context_retriever import retrieve_copilot_context

copilot_bp = Blueprint("ai_copilot", __name__)


def _fallback_grounded_response(question: str, ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic, evidence-grounded SOC analyst response when no external LLM API key is set."""
    q = question.lower()
    summary = ctx["soc_summary"]
    inc = ctx["focused_incident"]
    scans = ctx["relevant_scans"]
    refs: List[str] = []

    # Educational question: difference between phishing and network intrusion
    if "difference" in q and ("phishing" in q or "network" in q):
        answer = (
            "Phishing (Email/URL) targets human users via deceptive messages or lookalike links to steal credentials or trigger fraudulent actions. "
            "Network Intrusion (NIDS) targets infrastructure and network protocols (e.g., DDoS floods, PortScans, DoS, Brute Force) at the packet/flow level. "
            "In ThreatFusion AI, Email (`email_tfidf_lr_v1`) and URL (`url_v2_lr`) inspect text/lexical patterns, while Network (`network_xgb_v1`) inspects 32 CIC-IDS2017 traffic flow statistics."
        )
        steps = [
            "Inspect Email & URL scans for social-engineering indicators and embedded IOCs.",
            "Inspect Network scans for anomalous port, packet-size, or flow-duration patterns.",
            "Check Threat Intelligence Incidents to see if an extracted IOC appears across channels.",
        ]
    elif "most alerts" in q or "which module" in q or "statistics" in q:
        alerts = summary["alerts_by_module"]
        top_mod = max(alerts, key=lambda k: alerts[k]) if summary["total_alerts"] > 0 else None
        if top_mod and alerts[top_mod] > 0:
            answer = (
                f"Across {summary['total_scans']} recorded scan(s), {summary['total_alerts']} threat alert(s) were detected. "
                f"The **{top_mod.upper()}** module has generated the most alerts ({alerts[top_mod]}), "
                f"followed by Email ({alerts['email']}), URL ({alerts['url']}), and Network ({alerts['network']})."
            )
        else:
            answer = (
                f"Currently {summary['total_scans']} scan(s) and 0 threat alerts are recorded in the SOC database. "
                "Run scans in Email, URL, or Network Detection to generate live alert statistics."
            )
        steps = ["Review the Overview and Threat Intelligence pages for module breakdowns."]
    elif ("incident" in q or "summarize" in q or "related indicators" in q) and inc:
        refs.append(inc["incident_id"])
        refs.extend(inc.get("event_ids", [])[:5])
        ind_list = [f"{i['type']}:{i['value']}" for i in inc.get("indicators", [])[:6]]
        ev_lines = "; ".join(inc.get("evidence", [])[:3])
        answer = (
            f"**Incident {inc['incident_id']}** ({inc['severity']}, risk score {inc['risk_score']}/100, status: {inc['status']}): "
            f"{inc['summary']} Scoring: {inc['scoring_methodology']}. "
            + (f"Linked indicators: {', '.join(ind_list)}. " if ind_list else "No external IOCs extracted. ")
            + (f"Supporting evidence: {ev_lines}." if ev_lines else "")
        )
        steps = [
            f"Open Incident {inc['incident_id']} in the Threat Relationship Graph to inspect linked nodes.",
            "Verify whether matched indicators are CONFIRMED (shared URL/domain/IP) or POTENTIAL.",
            "Record analyst verdict (TRUE_POSITIVE / FALSE_POSITIVE / RESOLVED) in the Incident panel.",
        ]
    elif scans:
        latest = scans[0]
        refs.append(latest["event_id"])
        if latest.get("incident_id"):
            refs.append(latest["incident_id"])
        exp = latest.get("explainability") or {}
        top_feats = exp.get("top_features", [])[:4]
        feat_str = ", ".join(f"{f['feature']} ({f['contribution']:+.3f})" for f in top_feats)
        answer = (
            f"Latest **{latest['module'].upper()}** scan (`{latest['event_id']}`, model `{latest['model_version']}`): "
            f"classified as **{latest['prediction']}** with risk score **{latest['risk_score']}/100** "
            f"(uncalibrated confidence: {latest.get('confidence')}). "
            + (f"Top model feature contributions ({exp.get('method', 'local')}): {feat_str}." if feat_str else latest["summary"])
        )
        steps = [
            "Review the Explainable AI panel for full positive/negative feature contributions.",
            "Check if any extracted indicators match other modules in Threat Intelligence.",
        ]
    else:
        answer = (
            "No scan events or security incidents are currently recorded in the ThreatFusion database. "
            "Submit an Email, URL, or Network scan first, then ask me to explain the prediction or summarize incidents."
        )
        steps = ["Run a scan in URL, Email, or Network Detection."]

    return {
        "answer": answer,
        "mode": "fallback_grounded_analyst",
        "references": sorted(set(refs)),
        "suggested_steps": steps,
        "ai_disclaimer": "AI-generated explanation grounded strictly in ThreatFusion AI scan and incident records (no external LLM API key configured).",
    }


def _call_optional_openai(question: str, ctx: Dict[str, Any], api_key: str) -> Dict[str, Any]:
    """Optional OpenAI-compatible chat completion using only read-only retrieved context."""
    model_name = os.environ.get("THREATFUSION_LLM_MODEL", "gpt-4o-mini")
    system_prompt = (
        "You are ThreatFusion AI Security Copilot. Answer strictly using the provided JSON context. "
        "Never fabricate incidents, URLs, or metrics. Clearly state when evidence is absent."
    )
    body = json.dumps(
        {
            "model": model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Context:\n{json.dumps(ctx)}\n\nQuestion: {question}"},
            ],
            "temperature": 0.2,
            "max_tokens": 450,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        res_json = json.loads(resp.read().decode("utf-8"))
    content = res_json["choices"][0]["message"]["content"]
    return {
        "answer": content,
        "mode": "llm_assisted",
        "references": [],
        "suggested_steps": [],
        "ai_disclaimer": f"AI-generated explanation ({model_name}) grounded in ThreatFusion AI read-only context.",
    }


@copilot_bp.route("/api/copilot/chat", methods=["POST"])
def copilot_chat():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON payload required."}), 400
    question = str(payload.get("question", "")).strip()
    if not question:
        return jsonify({"error": "Question cannot be empty."}), 400

    selected_inc = payload.get("incident_id")
    ctx = retrieve_copilot_context(question, selected_incident_id=selected_inc)

    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("THREATFUSION_LLM_API_KEY")
    if api_key:
        try:
            return jsonify(_call_optional_openai(question, ctx, api_key)), 200
        except Exception:
            # Graceful fallback if external API fails
            pass

    return jsonify(_fallback_grounded_response(question, ctx)), 200
