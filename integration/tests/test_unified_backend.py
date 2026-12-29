"""Pytest suite for the ThreatFusion AI unified Flask backend."""

from __future__ import annotations

import csv
import importlib
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


REQUIRED_CONTRACT_KEYS = {"module", "prediction", "risk_score", "confidence", "reasons", "model_version"}


@pytest.fixture(scope="session")
def unified_client(tmp_path_factory) -> tuple[Dict[str, Dict[str, Any]], Any]:
    """Create the unified Flask test client and a shared temp CSV for network scan tests."""
    import integration.unified_api as unified_api

    unified_api = importlib.reload(unified_api)
    app = unified_api.create_unified_app()
    app.config["TESTING"] = True
    client = app.test_client()
    status = app.config.get("THREATFUSION_MODULE_STATUS", {})

    # Prepare a small valid CIC-style CSV for the network scan test
    mod = status.get("network", {})
    col_path = mod.get("feature_columns_path")
    tmp_csv = ""
    if col_path and Path(col_path).exists():
        cols = json.loads(Path(col_path).read_text(encoding="utf-8"))
        benign = {c: 0.0 for c in cols}
        benign.update(
            {
                "Destination Port": 80,
                "Flow Duration": 20000,
                "Total Fwd Packets": 5,
                "Total Backward Packets": 5,
                "Total Length of Fwd Packets": 300,
                "Total Length of Bwd Packets": 1500,
                "Flow Bytes/s": 90000,
                "Flow Packets/s": 500,
            }
        )
        csv_path = tmp_path_factory.mktemp("tf_net") / "sample.csv"
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(benign.keys()))
            w.writeheader()
            w.writerow(benign)
        tmp_csv = str(csv_path)

    return {"status": status, "network_csv": tmp_csv}, client


def test_unified_health(unified_client):
    status, client = unified_client
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.get_json()
    assert data["service"] == "ThreatFusion AI Unified Backend"
    assert "modules" in data
    for name in ("email", "url", "network"):
        assert name in data["modules"]


def test_email_health(unified_client):
    status, client = unified_client
    if not status.get("email", {}).get("available"):
        pytest.skip("Email module unavailable")
    r = client.get("/api/email/health")
    assert r.status_code == 200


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
    # Contract keys must always be present; response may include additive verification fields.
    assert REQUIRED_CONTRACT_KEYS.issubset(set(d.keys()))
    assert d["module"] == "url"
    # Raw ML prediction preserved for backward compatibility.
    assert d["prediction"] == "BENIGN"
    # User-facing classification is exposed separately and must be consistent.
    assert d.get("user_label") in {"LEGITIMATE", "UNVERIFIED", "SUSPICIOUS"}
    assert d.get("classification") in {"TRUSTED", "SAFE", "UNVERIFIED", "SUSPICIOUS"}
    assert d.get("ml_prediction") == "BENIGN"
    assert 0 <= d["risk_score"] <= 100
    assert d["confidence"] is None or (0 <= d["confidence"] <= 1)
    assert isinstance(d["reasons"], list)
    assert d["model_version"].startswith("url_")


def test_network_health(unified_client):
    status, client = unified_client
    if not status.get("network", {}).get("available"):
        pytest.skip("Network module unavailable")
    r = client.get("/api/network/health")
    assert r.status_code == 200
    d = r.get_json()
    assert d["module"] == "network"
    assert "model_version" in d


def test_network_scan_contract(unified_client):
    ctx, client = unified_client
    csv_path = ctx.get("network_csv")
    if not csv_path:
        pytest.skip("Network test CSV unavailable")
    with open(csv_path, "rb") as f:
        r = client.post("/api/network/scan", data={"file": (f, "sample.csv")}, content_type="multipart/form-data")
    assert r.status_code == 200
    d = r.get_json()
    assert set(d.keys()) == REQUIRED_CONTRACT_KEYS
    assert d["module"] == "network"
    assert d["prediction"] in {"BENIGN", "ATTACK"}
    assert 0 <= d["risk_score"] <= 100
    assert d["confidence"] is None or (0 <= d["confidence"] <= 1)
    assert isinstance(d["reasons"], list)
    assert d["model_version"] == "network_xgb_cicids2017_v1"
    assert isinstance(d.get("results"), list)
    assert d["total_flows"] >= 1


def test_invalid_url_returns_400(unified_client):
    _, client = unified_client
    r = client.post("/api/url/scan", json={"url": "not a valid url !!!"})
    assert r.status_code == 400
    d = r.get_json()
    assert "error" in d
