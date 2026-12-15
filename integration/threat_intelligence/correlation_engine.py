"""Evidence-based cross-module threat correlation and relationship graph builder."""

from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

CONFIRMED_TYPES = {"url", "domain", "ip"}
POTENTIAL_TYPES = {"port", "attack_pattern"}


def find_indicator_matches(
    new_event: Dict[str, Any],
    existing_events: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Find defensible indicator matches between a new event and prior events.

    Clearly distinguishes:
    - CONFIRMED: Exact shared URL, domain, or IP indicator.
    - POTENTIAL: Shared destination port or attack pattern among threat events.
    """
    new_inds = {(i["type"], i["value"]) for i in new_event.get("indicators", [])}
    if not new_inds:
        return []

    matches: List[Dict[str, Any]] = []
    for prev in existing_events:
        if prev["event_id"] == new_event["event_id"]:
            continue
        prev_inds = {(i["type"], i["value"]) for i in prev.get("indicators", [])}
        shared = new_inds & prev_inds
        if not shared:
            continue

        for ind_type, ind_val in sorted(shared):
            if ind_type in CONFIRMED_TYPES:
                rel_type = "CONFIRMED"
                reason = (
                    f"Confirmed indicator match on {ind_type} '{ind_val}' "
                    f"between {prev['module']} ({prev['event_id']}) and {new_event['module']} ({new_event['event_id']})"
                )
            elif ind_type in POTENTIAL_TYPES and (new_event.get("is_threat") or prev.get("is_threat")):
                rel_type = "POTENTIAL"
                reason = (
                    f"Potential relationship on {ind_type} '{ind_val}' "
                    f"between {prev['module']} ({prev['event_id']}) and {new_event['module']} ({new_event['event_id']})"
                )
            else:
                continue

            matches.append(
                {
                    "relationship_type": rel_type,
                    "indicator_type": ind_type,
                    "indicator_value": ind_val,
                    "source_event_id": prev["event_id"],
                    "target_event_id": new_event["event_id"],
                    "source_module": prev["module"],
                    "target_module": new_event["module"],
                    "cross_module": prev["module"] != new_event["module"],
                    "existing_incident_id": prev.get("incident_id"),
                    "reason": reason,
                }
            )

    return matches


def build_threat_graph(
    events: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    module_filter: str | None = None,
    severity_filter: str | None = None,
) -> Dict[str, Any]:
    """Construct nodes, edges, and timeline from actual stored events, IOCs, and incidents."""
    inc_by_id = {inc["incident_id"]: inc for inc in incidents}
    filtered_events = []
    for ev in events:
        if module_filter and module_filter != "all" and ev["module"] != module_filter:
            continue
        if severity_filter and severity_filter != "all":
            r = float(ev.get("risk_score", 0.0))
            sev = "CRITICAL" if r >= 75 else "HIGH" if r >= 50 else "MEDIUM" if r >= 25 else "LOW"
            if sev != severity_filter.upper():
                continue
        filtered_events.append(ev)

    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    edge_keys: Set[Tuple[str, str, str]] = set()

    def _add_node(nid: str, ntype: str, label: str, data: Dict[str, Any]) -> None:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "node_type": ntype, "label": label, "data": data}

    def _add_edge(src: str, dst: str, label: str, confirmed: bool) -> None:
        ek = (src, dst, label)
        if ek not in edge_keys:
            edge_keys.add(ek)
            edges.append(
                {
                    "id": f"{src}->{dst}:{label}",
                    "source": src,
                    "target": dst,
                    "label": label,
                    "relationship_type": "CONFIRMED" if confirmed else "POTENTIAL",
                }
            )

    for ev in filtered_events:
        ev_id = ev["event_id"]
        mod = ev["module"]
        ntype = "Email" if mod == "email" else "URL" if mod == "url" else "Network Event"
        _add_node(
            ev_id,
            ntype,
            f"{ntype}: {ev['prediction']}",
            {
                "module": mod,
                "prediction": ev["prediction"],
                "attack_type": ev.get("attack_type"),
                "risk_score": ev["risk_score"],
                "confidence": ev.get("confidence"),
                "model_version": ev["model_version"],
                "timestamp": ev["timestamp"],
                "summary": ev["summary"],
                "is_threat": ev["is_threat"],
            },
        )

        for ind in ev.get("indicators", []):
            itype = ind["type"]
            ival = ind["value"]
            ind_node_id = f"IND:{itype}:{ival}"
            ind_node_type = (
                "IP Address"
                if itype == "ip"
                else "Domain"
                if itype == "domain"
                else "URL"
                if itype == "url"
                else "Threat Indicator"
            )
            _add_node(
                ind_node_id,
                ind_node_type,
                f"{itype.upper()}: {ival[:36]}",
                {"indicator_type": itype, "value": ival, "is_threat": ev["is_threat"]},
            )
            _add_edge(ev_id, ind_node_id, f"extracted_{itype}", confirmed=(itype in CONFIRMED_TYPES))

        inc_id = ev.get("incident_id")
        if inc_id and inc_id in inc_by_id:
            inc = inc_by_id[inc_id]
            _add_node(
                inc_id,
                "Security Incident",
                f"{inc_id} ({inc['severity']})",
                {
                    "incident_id": inc_id,
                    "title": inc["title"],
                    "severity": inc["severity"],
                    "risk_score": inc["risk_score"],
                    "status": inc["status"],
                    "summary": inc["summary"],
                    "is_threat": True,
                },
            )
            _add_edge(ev_id, inc_id, "linked_to_incident", confirmed=True)

    timeline = [
        {
            "event_id": ev["event_id"],
            "timestamp": ev["timestamp"],
            "module": ev["module"],
            "prediction": ev["prediction"],
            "risk_score": ev["risk_score"],
            "summary": ev["summary"],
            "incident_id": ev.get("incident_id"),
        }
        for ev in filtered_events
    ]

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "timeline": timeline,
    }
