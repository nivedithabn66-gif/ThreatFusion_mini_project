"""Flask API integration tests for POST /api/url/scan and GET /api/url/health."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from src.api import create_app


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_url_health_endpoint(client):
    resp = client.get("/api/url/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["module"] == "url"
    assert data["status"] == "healthy"


def test_url_scan_endpoint_valid_urls(client):
    expected_keys = {"module", "prediction", "risk_score", "confidence", "reasons", "model_version"}

    resp1 = client.post("/api/url/scan", json={"url": "https://www.google.com"})
    assert resp1.status_code == 200
    d1 = resp1.get_json()
    assert set(d1.keys()) == expected_keys
    assert d1["module"] == "url"
    assert d1["prediction"] == "BENIGN"

    resp2 = client.post(
        "/api/url/scan",
        json={"url": "http://192.168.1.2/paypal-login-verify/secure/account.php"},
    )
    assert resp2.status_code == 200
    d2 = resp2.get_json()
    assert set(d2.keys()) == expected_keys
    assert d2["module"] == "url"
    assert d2["prediction"] == "PHISHING"

    # Batch endpoint
    resp3 = client.post(
        "/api/url/scan",
        json={"urls": ["https://www.github.com", "http://verify-account-login.tk/signin"]},
    )
    assert resp3.status_code == 200
    d3 = resp3.get_json()
    assert d3["module"] == "url"
    assert len(d3["results"]) == 2


def test_domain_aware_brand_and_three_state_regression(client):
    # 1. Five previously reported legitimate URLs must be BENIGN
    for u in (
        "https://web.whatsapp.com/",
        "https://www.google.com/",
        "https://www.youtube.com/",
        "https://github.com/",
        "https://www.microsoft.com/",
        "https://www.amazon.in/",
        "https://example.org/",
    ):
        r = client.post("/api/url/scan", json={"url": u})
        assert r.status_code == 200
        d = r.get_json()
        assert d["prediction"] == "BENIGN", f"Unexpected {d['prediction']} for {u}: {d}"
        assert "Contains sensitive brand name in URL string" not in d["reasons"]

    # 2. Brand impersonation in hostname -> PHISHING
    r_imp = client.post("/api/url/scan", json={"url": "https://whatsapp-account-verification.example/login"})
    assert r_imp.status_code == 200
    d_imp = r_imp.get_json()
    assert d_imp["prediction"] == "PHISHING"
    assert any("impersonation" in reason.lower() for reason in d_imp["reasons"])

    # 3. Brand + login in path -> PHISHING
    r_path = client.post("/api/url/scan", json={"url": "https://example.com/whatsapp/login"})
    assert r_path.status_code == 200
    d_path = r_path.get_json()
    assert d_path["prediction"] == "PHISHING"
    assert any("path" in reason.lower() for reason in d_path["reasons"])

    # 4. Brand in query parameter -> UNCERTAIN (not blindly BENIGN or confirmed PHISHING)
    r_q = client.post("/api/url/scan", json={"url": "https://example.com/?redirect=whatsapp"})
    assert r_q.status_code == 200
    d_q = r_q.get_json()
    assert d_q["prediction"] == "UNCERTAIN"
    assert any("query" in reason.lower() for reason in d_q["reasons"])

    # 5. Official auth URLs without secondary phishing evidence -> UNCERTAIN (never PHISHING)
    for auth_u in (
        "https://github.com/login",
        "https://accounts.google.com/signin",
        "https://login.microsoftonline.com/",
    ):
        r_a = client.post("/api/url/scan", json={"url": auth_u})
        assert r_a.status_code == 200
        assert r_a.get_json()["prediction"] == "UNCERTAIN"


def test_url_scan_endpoint_invalid_inputs(client):
    assert client.post("/api/url/scan", data="plain text").status_code == 400
    assert client.post("/api/url/scan", json={}).status_code == 400
    assert client.post("/api/url/scan", json={"url": ""}).status_code == 400
    assert client.post("/api/url/scan", json={"url": "not a valid url"}).status_code == 400
    assert client.post("/api/url/scan", json={"url": 123}).status_code == 400
