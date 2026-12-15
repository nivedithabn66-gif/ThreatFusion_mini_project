"""Comprehensive integration tests for ThreatFusion AI Unified Flask Backend."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import joblib
import pandas as pd
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.unified_api import create_unified_app

REQUIRED_CONTRACT_KEYS = {"module", "prediction", "risk_score", "confidence", "reasons", "model_version"}


@pytest.fixture(scope="module")
def unified_client():
    app = create_unified_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield app, client


def test_unified_startup_and_routes(unified_client):
    app, _ = unified_client
    assert "email_detection" in app.blueprints
    assert "url_detection" in app.blueprints
    assert "network_nids" in app.blueprints

    rules = {rule.rule for rule in app.url_map.iter_rules()}
    for expected_route in [
        "/api/health",
        "/api/email/health",
        "/api/email/scan",
        "/api/url/health",
        "/api/url/scan",
        "/api/network/health",
        "/api/network/scan",
    ]:
        assert expected_route in rules, f"Missing route: {expected_route}"


def test_unified_and_module_health_endpoints(unified_client):
    _, client = unified_client

    r_root = client.get("/")
    assert r_root.status_code == 200
    assert r_root.get_json()["service"] == "ThreatFusion AI Unified Backend"

    r = client.get("/api/health")
    assert r.status_code == 200
    d = r.get_json()
    assert d["status"] == "healthy"
    assert d["modules"]["email"]["available"] is True
    assert d["modules"]["email"]["model_version"] == "email_tfidf_lr_v1"
    assert d["modules"]["url"]["available"] is True
    assert d["modules"]["url"]["model_version"] == "url_v3_lr"
    assert d["modules"]["network"]["available"] is True
    assert d["modules"]["network"]["model_version"] == "network_xgb_v1"

    assert client.get("/api/email/health").status_code == 200
    assert client.get("/api/url/health").status_code == 200
    assert client.get("/api/network/health").status_code == 200


def test_email_scan_contract(unified_client):
    _, client = unified_client
    r = client.post(
        "/api/email/scan",
        json={
            "subject": "Urgent: Verify your account",
            "body": "Click https://login-verify.tk/auth to confirm your password.",
        },
    )
    assert r.status_code == 200
    d = r.get_json()
    assert set(d.keys()) == REQUIRED_CONTRACT_KEYS
    assert d["module"] == "email"
    assert d["prediction"] in {"PHISHING", "LEGITIMATE"}
    assert 0 <= d["risk_score"] <= 100
    assert d["confidence"] is None or (0 <= d["confidence"] <= 1)
    assert isinstance(d["reasons"], list)
    assert d["model_version"] == "email_tfidf_lr_v1"


def test_url_scan_contract(unified_client):
    _, client = unified_client
    r = client.post("/api/url/scan", json={"url": "https://github.com/scikit-learn/scikit-learn"})
    assert r.status_code == 200
    d = r.get_json()
    assert set(d.keys()) == REQUIRED_CONTRACT_KEYS
    assert d["module"] == "url"
    assert d["prediction"] == "BENIGN"
    assert 0 <= d["risk_score"] <= 100
    assert d["confidence"] is None or (0 <= d["confidence"] <= 1)
    assert isinstance(d["reasons"], list)
    assert d["model_version"] == "url_v3_lr"


def test_network_scan_contract(unified_client):
    _, client = unified_client
    sel_feats = joblib.load(PROJECT_ROOT / "network_intrusion_detection/models/selected_features.pkl")

    # Use real CIC-IDS2017 row from MachineLearningCVE if present, else realistic zero/numeric flow
    ddos_csv = PROJECT_ROOT / "MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
    if ddos_csv.exists():
        df = pd.read_csv(ddos_csv, nrows=5)
        df.columns = [c.strip() for c in df.columns]
        flow_payload = df[sel_feats].iloc[0].to_dict()
    else:
        flow_payload = {f: 0.0 for f in sel_feats}

    r = client.post("/api/network/scan", json=flow_payload)
    assert r.status_code == 200
    d = r.get_json()
    assert REQUIRED_CONTRACT_KEYS.issubset(set(d.keys()))
    assert d["module"] == "network"
    assert d["prediction"] in {"BENIGN", "ATTACK"}
    assert 0 <= d["risk_score"] <= 100
    assert d["confidence"] is None or (0 <= d["confidence"] <= 1)
    assert isinstance(d["reasons"], list) and len(d["reasons"]) >= 1
    assert d["model_version"] == "network_xgb_v1"


def test_invalid_inputs_across_all_modules(unified_client):
    _, client = unified_client
    assert client.post("/api/email/scan", json={"email_text": ""}).status_code == 400
    assert client.post("/api/email/scan", data="bad").status_code == 400
    assert client.post("/api/url/scan", json={"url": ""}).status_code == 400
    assert client.post("/api/url/scan", json={"url": "not a url"}).status_code == 400
    assert client.post("/api/network/scan", json={"Destination Port": 80}).status_code == 400
    assert client.post("/api/network/scan").status_code == 400


def test_independent_module_availability_degraded():
    """Failure in one module must not mark the remaining modules unavailable."""
    from integration import unified_api

    real_loader = unified_api._load_module_isolated

    def fake_loader(mod_key):
        if mod_key == "network":
            return None, {"available": False, "status": "unavailable", "model_version": None, "error": "simulated failure"}
        return real_loader(mod_key)

    with patch.object(unified_api, "_load_module_isolated", side_effect=fake_loader):
        app = unified_api.create_unified_app()
        with app.test_client() as client:
            r = client.get("/api/health")
            assert r.status_code == 200
            d = r.get_json()
            assert d["status"] == "degraded"
            assert d["modules"]["email"]["available"] is True
            assert d["modules"]["url"]["available"] is True
            assert d["modules"]["network"]["available"] is False
