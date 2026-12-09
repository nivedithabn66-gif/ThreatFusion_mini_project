"""Flask API integration tests for POST /api/email/scan and GET /api/email/health."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from src.api import create_app
from src.predict import load_artifacts


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_email_health_endpoint(client):
    cfg = load_artifacts()["model_config"]
    resp = client.get("/api/email/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["module"] == "email"
    assert data["status"] == "healthy"
    assert data["model_version"] == cfg["model_version"]


def test_email_scan_endpoint_valid_requests(client):
    expected_keys = {"module", "prediction", "risk_score", "confidence", "reasons", "model_version"}
    cfg = load_artifacts()["model_config"]

    r1 = client.post(
        "/api/email/scan",
        json={
            "subject": "Verify your bank account immediately",
            "body": "Click http://login-verify-bank.tk/auth to update your password.",
        },
    )
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert set(d1.keys()) == expected_keys
    assert d1["module"] == "email"
    assert d1["prediction"] == "PHISHING"
    assert d1["model_version"] == cfg["model_version"]

    r2 = client.post(
        "/api/email/scan",
        json={"email_text": "Hi team, please review the attached schedule for next Tuesday's meeting."},
    )
    assert r2.status_code == 200
    d2 = r2.get_json()
    assert set(d2.keys()) == expected_keys
    assert d2["module"] == "email"
    assert d2["prediction"] in {"PHISHING", "LEGITIMATE"}
    assert d2["model_version"] == cfg["model_version"]


def test_email_scan_endpoint_invalid_requests(client):
    assert client.post("/api/email/scan", data="plain text").status_code == 400
    assert client.post("/api/email/scan", json={}).status_code == 400
    assert client.post("/api/email/scan", json={"email_text": ""}).status_code == 400
    assert client.post("/api/email/scan", json={"email_text": "   "}).status_code == 400
    assert client.post("/api/email/scan", json={"subject": 123, "body": "ok"}).status_code == 400
