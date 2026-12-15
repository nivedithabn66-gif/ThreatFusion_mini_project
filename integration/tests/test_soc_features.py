"""Tests for ThreatFusion AI SOC Intelligence, Explainable AI, Graph, Copilot, and Monitoring."""

from __future__ import annotations

import os
import json
import sys
from pathlib import Path

import joblib
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture()
def soc_client(tmp_path, monkeypatch):
    """Create an isolated SQLite DB per test run and return unified test client."""
    db_file = tmp_path / "test_threatfusion.db"
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(db_file))
    # Ensure no external LLM key is used during fallback test
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("THREATFUSION_LLM_API_KEY", raising=False)

    from integration.unified_api import create_unified_app

    app = create_unified_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_cross_channel_correlation_and_incidents(soc_client):
    phish_url = "http://192.168.1.20/paypal-login-verify/secure/account.php"

    # 1. Email scan containing the phishing URL
    r_email = soc_client.post(
        "/api/email/scan",
        json={
            "subject": "Urgent: Verify your PayPal account",
            "body": f"Click {phish_url} to confirm your password immediately.",
        },
    )
    assert r_email.status_code == 200
    assert r_email.get_json()["prediction"] == "PHISHING"

    # 2. URL scan of the exact same URL -> should correlate into the SAME incident!
    r_url = soc_client.post("/api/url/scan", json={"url": phish_url})
    assert r_url.status_code == 200
    assert r_url.get_json()["prediction"] == "PHISHING"

    # 3. Verify incident & evidence
    r_inc = soc_client.get("/api/intelligence/incidents")
    assert r_inc.status_code == 200
    incidents = r_inc.get_json()["incidents"]
    assert len(incidents) >= 1
    inc = incidents[0]
    assert len(inc["event_ids"]) == 2
    assert any("Confirmed indicator match" in ev for ev in inc["evidence"])

    # 4. Single incident detail + analyst feedback
    r_det = soc_client.get(f"/api/intelligence/incidents/{inc['incident_id']}")
    assert r_det.status_code == 200
    assert len(r_det.get_json()["events"]) == 2

    r_fb = soc_client.post(
        f"/api/intelligence/incidents/{inc['incident_id']}/feedback",
        json={"verdict": "INVESTIGATING", "notes": "Confirmed cross-channel phishing IOC."},
    )
    assert r_fb.status_code == 200
    assert r_fb.get_json()["incident"]["status"] == "INVESTIGATING"

    # 5. Indicator correlation endpoint
    r_corr = soc_client.post("/api/intelligence/correlate", json={"indicator": "192.168.1.20"})
    assert r_corr.status_code == 200
    assert r_corr.get_json()["count"] == 2


def test_explainability_all_three_modules(soc_client):
    # Email XAI
    r_em = soc_client.post(
        "/api/explain/email",
        json={"subject": "Verify account", "body": "Click https://verify.tk/login to confirm password."},
    )
    assert r_em.status_code == 200
    d_em = r_em.get_json()
    assert d_em["module"] == "email"
    assert len(d_em["top_features"]) >= 1
    assert len(d_em["global_top_features"]) >= 1

    # URL XAI
    r_url = soc_client.post("/api/explain/url", json={"url": "http://192.168.1.20/paypal-login-verify/account.php"})
    assert r_url.status_code == 200
    d_url = r_url.get_json()
    assert d_url["module"] == "url"
    assert len(d_url["top_features"]) >= 1

    # Network SHAP XAI
    sel_feats = joblib.load(PROJECT_ROOT / "network_intrusion_detection/models/selected_features.pkl")
    flow = {f: 0.0 for f in sel_feats}
    flow["Destination Port"] = 80
    r_net = soc_client.post("/api/explain/network", json=flow)
    assert r_net.status_code == 200
    d_net = r_net.get_json()
    assert d_net["module"] == "network"
    assert "SHAP" in d_net["method"]
    assert len(d_net["top_features"]) >= 1


def test_threat_graph_copilot_and_monitoring(soc_client):
    soc_client.post("/api/url/scan", json={"url": "http://192.168.1.20/paypal-login-verify/account.php"})

    # Graph
    r_graph = soc_client.get("/api/intelligence/graph")
    assert r_graph.status_code == 200
    g = r_graph.get_json()
    assert len(g["nodes"]) >= 2
    assert len(g["edges"]) >= 1
    assert len(g["timeline"]) >= 1

    # Copilot fallback
    r_cop = soc_client.post("/api/copilot/chat", json={"question": "Summarize the latest security incidents"})
    assert r_cop.status_code == 200
    c_data = r_cop.get_json()
    assert c_data["mode"] == "fallback_grounded_analyst"
    assert len(c_data["answer"]) > 20
    assert len(c_data["references"]) >= 1

    assert soc_client.post("/api/copilot/chat", json={"question": ""}).status_code == 400

    # Monitoring feed
    r_mon = soc_client.get("/api/monitoring/feed")
    assert r_mon.status_code == 200
    assert r_mon.get_json()["count"] >= 1


def test_auto_scanner_and_tested_data_training(soc_client):
    # 1. Auto-detect URL (benign & phishing)
    r_u1 = soc_client.post("/api/scan/auto", json={"input": "https://github.com/scikit-learn/scikit-learn"})
    assert r_u1.status_code == 200
    assert r_u1.get_json()["detected_type"] == "url"
    assert r_u1.get_json()["scan_result"]["prediction"] in {"BENIGN", "PHISHING"}

    r_u2 = soc_client.post("/api/scan/auto", json={"input": "http://192.168.1.20/paypal-login/verify"})
    assert r_u2.status_code == 200
    assert r_u2.get_json()["detected_type"] == "url"

    # Add 2 more URL samples so we have >=4 across both classes for candidate training
    soc_client.post("/api/scan/auto", json={"input": "https://docs.python.org/3/"})
    soc_client.post("/api/scan/auto", json={"input": "http://login-verify.tk/secure/update-password"})

    # 2. Auto-detect Email
    r_em = soc_client.post(
        "/api/scan/auto",
        json={"input": "Subject: Urgent Verification\nPlease click https://verify-login.tk/auth to confirm your password."},
    )
    assert r_em.status_code == 200
    assert r_em.get_json()["detected_type"] == "email"

    # 3. Auto-detect Network JSON (full 32 features)
    sel_feats = joblib.load(PROJECT_ROOT / "network_intrusion_detection/models/selected_features.pkl")
    net_flow = {f: 0.0 for f in sel_feats}
    net_flow["Destination Port"] = 54865
    net_flow["Flow Duration"] = 3
    r_net = soc_client.post("/api/scan/auto", json={"input": json.dumps(net_flow)})
    assert r_net.status_code == 200
    assert r_net.get_json()["detected_type"] == "network"

    # 4. Tested data list & label update
    r_td = soc_client.get("/api/tested-data")
    assert r_td.status_code == 200
    td = r_td.get_json()
    assert td["count"] >= 6
    first_id = td["samples"][0]["sample_id"]
    assert soc_client.post(f"/api/tested-data/{first_id}/label", json={"analyst_label": "BENIGN"}).status_code == 200

    # 5. Candidate training from saved URL tested data
    r_train = soc_client.post("/api/tested-data/train-candidate", json={"module": "url", "use_model_predictions": True})
    assert r_train.status_code == 200
    tr = r_train.get_json()
    assert tr["status"] == "trained"
    assert tr["samples_used"] >= 4


def test_security_headers_and_optional_api_key(soc_client, monkeypatch):
    # Security headers present on API responses
    r_health = soc_client.get("/api/health")
    assert r_health.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_health.headers.get("X-Frame-Options") == "DENY"
    assert "no-store" in (r_health.headers.get("Cache-Control") or "")

    # Optional API key enforcement
    monkeypatch.setenv("THREATFUSION_API_KEY", "secret-demo-key")
    assert soc_client.get("/api/health").status_code == 200
    assert soc_client.get("/api/intelligence/overview").status_code == 401
    assert soc_client.get("/api/intelligence/overview", headers={"X-API-Key": "secret-demo-key"}).status_code == 200
