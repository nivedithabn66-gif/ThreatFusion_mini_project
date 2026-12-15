"""Context retriever for the ThreatFusion AI Security Copilot."""

from __future__ import annotations

import re
from typing import Any, Dict

from integration.copilot.tools import (
    tool_get_incident_by_id,
    tool_get_incidents,
    tool_get_latest_scans,
    tool_get_soc_summary,
)

INCIDENT_ID_RE = re.compile(r"\bINC-[A-Z0-9]+\b", re.IGNORECASE)


def retrieve_copilot_context(question: str, selected_incident_id: str | None = None) -> Dict[str, Any]:
    """Retrieve strictly read-only SOC records relevant to the analyst's question."""
    q_lower = question.lower()
    summary = tool_get_soc_summary()
    incidents = tool_get_incidents(limit=5)

    # Check for explicit incident ID in question or UI context
    match = INCIDENT_ID_RE.search(question)
    target_inc_id = match.group(0).upper() if match else (selected_incident_id.upper() if selected_incident_id else None)
    focused_incident = tool_get_incident_by_id(target_inc_id) if target_inc_id else (incidents[0] if incidents else None)

    module_hint = None
    if "email" in q_lower or "phish" in q_lower:
        module_hint = "email"
    elif "url" in q_lower or "link" in q_lower or "domain" in q_lower:
        module_hint = "url"
    elif "network" in q_lower or "intrusion" in q_lower or "ddos" in q_lower or "portscan" in q_lower or "flow" in q_lower:
        module_hint = "network"

    latest_scans = tool_get_latest_scans(module=module_hint, limit=5)
    latest_all = tool_get_latest_scans(module=None, limit=5)

    return {
        "soc_summary": summary,
        "focused_incident": focused_incident,
        "recent_incidents": incidents,
        "relevant_scans": latest_scans or latest_all,
        "module_hint": module_hint,
    }
