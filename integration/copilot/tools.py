"""Read-only data access tools for the ThreatFusion AI Security Copilot."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from integration.storage import db


def tool_get_soc_summary() -> Dict[str, Any]:
    events = db.list_scan_events(limit=500)
    incidents = db.list_incidents(limit=200)
    indicators = db.list_indicators(limit=100)

    alerts_by_module = {"email": 0, "url": 0, "network": 0}
    scans_by_module = {"email": 0, "url": 0, "network": 0}
    for e in events:
        m = e["module"]
        scans_by_module[m] = scans_by_module.get(m, 0) + 1
        if e["is_threat"]:
            alerts_by_module[m] = alerts_by_module.get(m, 0) + 1

    return {
        "total_scans": len(events),
        "total_alerts": sum(alerts_by_module.values()),
        "scans_by_module": scans_by_module,
        "alerts_by_module": alerts_by_module,
        "total_incidents": len(incidents),
        "open_incidents": sum(1 for i in incidents if i.get("status") != "RESOLVED"),
        "top_indicators": indicators[:10],
    }


def tool_get_latest_scans(module: Optional[str] = None, limit: int = 5) -> List[Dict[str, Any]]:
    return db.list_scan_events(limit=limit, module=module)


def tool_get_incidents(limit: int = 10) -> List[Dict[str, Any]]:
    return db.list_incidents(limit=limit)


def tool_get_incident_by_id(incident_id: str) -> Optional[Dict[str, Any]]:
    return db.get_incident(incident_id)
