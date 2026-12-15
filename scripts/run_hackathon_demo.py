"""Reproducible ThreatFusion AI Hackathon Demonstration Workflow.

Uses clearly labeled synthetic demonstration inputs to exercise all 5 SOC features
end-to-end against the live backend (or Flask test client) and saves an investigation report.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.unified_api import create_unified_app

DEMO_EMAIL = {
    "subject": "[SYNTHETIC DEMO] Urgent Security Alert: Verify Account",
    "body": (
        "Dear user, unusual activity was detected. "
        "Please verify your credentials at https://demo-phish-portal.tk/login immediately."
    ),
}
DEMO_URL = "https://demo-phish-portal.tk/login"
REPORT_MD = PROJECT_ROOT / "integration" / "reports" / "hackathon_demo_report.md"
REPORT_JSON = PROJECT_ROOT / "integration" / "reports" / "hackathon_demo_report.json"


def run_demo() -> dict:
    app = create_unified_app()
    app.config["TESTING"] = True
    client = app.test_client()

    # 1. Submit synthetic phishing email
    email_res = client.post("/api/email/scan", json=DEMO_EMAIL).get_json()
    email_xai = client.post("/api/explain/email", json=DEMO_EMAIL).get_json()

    # 2-3. Extract & scan suspicious URL
    url_res = client.post("/api/url/scan", json={"url": DEMO_URL}).get_json()
    url_xai = client.post("/api/explain/url", json={"url": DEMO_URL}).get_json()

    # 4. Submit synthetic network flow
    sel_feats = joblib.load(PROJECT_ROOT / "network_intrusion_detection/models/selected_features.pkl")
    net_flow = {f: 0.0 for f in sel_feats}
    net_flow["Destination Port"] = 443
    net_flow["Flow Duration"] = 1200
    net_res = client.post("/api/network/scan", json=net_flow).get_json()
    net_xai = client.post("/api/explain/network", json=net_flow).get_json()

    # 5-6. Correlate matching indicator & retrieve unified incident
    corr = client.post("/api/intelligence/correlate", json={"indicator": "demo-phish-portal.tk"}).get_json()
    incidents = client.get("/api/intelligence/incidents").get_json().get("incidents", [])
    target_inc = next(
        (i for i in incidents if any("demo-phish-portal.tk" in str(ind.get("value", "")) for ind in i.get("indicators", []))),
        incidents[0] if incidents else None,
    )

    # 7. Relationship graph
    graph = client.get("/api/intelligence/graph").get_json()

    # 8-9. AI Copilot summary
    inc_id = target_inc["incident_id"] if target_inc else None
    copilot = client.post(
        "/api/copilot/chat",
        json={"question": "Summarize the latest correlated incident and recommended actions.", "incident_id": inc_id},
    ).get_json()

    # 10. Live SOC monitoring feed
    feed = client.get("/api/monitoring/feed").get_json()

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "demo_notice": "All inputs in this demonstration are controlled synthetic test samples.",
        "email_scan": email_res,
        "url_scan": url_res,
        "network_scan": net_res,
        "correlation_matches": corr.get("count", 0),
        "incident": target_inc,
        "graph_counts": {"nodes": len(graph.get("nodes", [])), "edges": len(graph.get("edges", []))},
        "explainability_methods": {
            "email": email_xai.get("method"),
            "url": url_xai.get("method"),
            "network": net_xai.get("method"),
        },
        "copilot_mode": copilot.get("mode"),
        "copilot_answer": copilot.get("answer"),
        "monitoring_feed_count": feed.get("count", 0),
    }

    REPORT_MD.parent.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    REPORT_MD.write_text(
        f"# ThreatFusion AI — Hackathon Demonstration Investigation Report\n\n"
        f"- **Generated At**: {summary['generated_at']}\n"
        f"- **Notice**: {summary['demo_notice']}\n\n"
        f"## 1. Detection Results\n"
        f"- **Email**: `{email_res['prediction']}` (risk `{email_res['risk_score']}/100`, model `{email_res['model_version']}`)\n"
        f"- **URL**: `{url_res['prediction']}` (risk `{url_res['risk_score']}/100`, model `{url_res['model_version']}`)\n"
        f"- **Network**: `{net_res['prediction']}` (risk `{net_res['risk_score']}/100`, model `{net_res['model_version']}`)\n\n"
        f"## 2. Threat Correlation & Incident\n"
        f"- **Correlated Events on `demo-phish-portal.tk`**: {summary['correlation_matches']}\n"
        f"- **Incident ID**: `{inc_id}`\n"
        f"- **Graph**: {summary['graph_counts']['nodes']} nodes, {summary['graph_counts']['edges']} edges\n\n"
        f"## 3. AI Copilot Summary (`{summary['copilot_mode']}`)\n"
        f"{summary['copilot_answer']}\n",
        encoding="utf-8",
    )
    return summary


if __name__ == "__main__":
    res = run_demo()
    print(json.dumps({"incident_id": (res.get("incident") or {}).get("incident_id"), "correlation_matches": res["correlation_matches"], "graph": res["graph_counts"]}, indent=2))
