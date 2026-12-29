"""Pytest suite for ThreatFusion Chrome Extension backend integration."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.unified_api import create_unified_app


@pytest.fixture()
def ext_client(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(tmp_path / "ext_test.db"))
    app = create_unified_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_manifest_v3_and_extension_files_exist():
    ext_dir = PROJECT_ROOT / "chrome_extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert "declarativeNetRequest" in manifest["permissions"]
    assert "webNavigation" in manifest["permissions"]
    for rel in (
        "background/service_worker.js",
        "background/navigation_monitor.js",
        "background/protection_manager.js",
        "background/rule_manager.js",
        "content/link_scanner.js",
        "content/page_scanner.js",
        "content/gmail_adapter.js",
        "content/email_scanner.js",
        "popup/popup.html",
        "warning/warning.html",
        "dashboard/dashboard.html",
        "services/api_client.js",
        "services/storage_service.js",
        "services/url_analyzer.js",
        "services/email_analyzer.js",
        "README.md",
    ):
        assert (ext_dir / rel).exists(), f"Missing {rel}"


def test_extension_telemetry_and_cors(ext_client, monkeypatch):
    # Unlisted extension origin must NOT receive Access-Control-Allow-Origin
    r_unlisted = ext_client.post(
        "/api/extension/telemetry",
        json={"url": "https://example.com"},
        headers={"Origin": "chrome-extension://unlistedextensionid"},
    )
    assert r_unlisted.status_code == 201
    assert r_unlisted.headers.get("Access-Control-Allow-Origin") is None

    # Allowlisted extension ID receives Access-Control-Allow-Origin
    monkeypatch.setenv("THREATFUSION_EXTENSION_IDS", "abcdefghijklmnop")
    r_tel = ext_client.post(
        "/api/extension/telemetry",
        json={
            "url": "http://192.168.1.20/paypal-login/verify",
            "category": "link_click",
            "action": "detected_threat",
            "prediction": "PHISHING",
            "risk_score": 96.5,
            "model_version": "url_v2_lr",
        },
        headers={"Origin": "chrome-extension://abcdefghijklmnop"},
    )
    assert r_tel.status_code == 201
    assert r_tel.headers.get("Access-Control-Allow-Origin") == "chrome-extension://abcdefghijklmnop"
    d = r_tel.get_json()
    assert d["status"] == "recorded"
    assert d["source"] == "chrome_extension"
    assert d["incident_id"] is not None

    # Invalid telemetry payload
    assert ext_client.post("/api/extension/telemetry", json={}).status_code == 400


def test_extension_false_positive_reporting(ext_client):
    r_fp = ext_client.post(
        "/api/extension/false-positive",
        json={"url": "https://example.org/login", "notes": "Verified internal test portal"},
    )
    assert r_fp.status_code == 201
    fp_data = r_fp.get_json()
    assert fp_data["feedback"]["verdict"] == "FALSE_POSITIVE"
    assert fp_data["trained"] is True

    # Re-verifying the reported genuine website now returns SAFE with 0 risk
    r_ver = ext_client.post("/api/url/verify", json={"url": "https://example.org/login", "country_code": "IN"})
    assert r_ver.status_code == 200
    v_data = r_ver.get_json()
    assert v_data["classification"] == "SAFE"
    assert v_data["ml_risk"]["risk_score"] == 0.0

    # Marking it Not Legitimate overrides and trains it as MALICIOUS (100 risk)
    r_bn = ext_client.post(
        "/api/extension/mark-not-legitimate",
        json={"url": "https://example.org/login", "notes": "User marked Not Legitimate"},
    )
    assert r_bn.status_code == 201
    bn_data = r_bn.get_json()
    assert bn_data["trained"] is True
    assert bn_data["classification"] == "MALICIOUS"

    r_ver2 = ext_client.post("/api/url/verify", json={"url": "https://example.org/login", "country_code": "IN"})
    assert r_ver2.status_code == 200
    v2_data = r_ver2.get_json()
    assert v2_data["classification"] == "MALICIOUS"
    assert v2_data["ml_risk"]["risk_score"] == 100.0


def test_email_extension_telemetry_and_monitoring_summary(ext_client):
    # Raw email body must never be persisted even if accidentally supplied
    r1 = ext_client.post(
        "/api/extension/email-telemetry",
        json={
            "message_key": "gmail_msg_1",
            "sender": "security@phishing-fixture.example",
            "subject": "Urgent Verification",
            "body": "SECRET_RAW_BODY_DO_NOT_STORE",
            "classification": "PHISHING",
            "risk_score": 93.5,
            "confidence": 0.94,
            "indicators": ["Urgent credential prompt"],
            "action": "scanned",
            "action_status": "inbox_preview",
        },
    )
    assert r1.status_code == 201
    assert r1.get_json()["classification"] == "PHISHING"

    r2 = ext_client.post(
        "/api/extension/email-telemetry",
        json={
            "message_key": "gmail_msg_1",
            "sender": "security@phishing-fixture.example",
            "subject": "Urgent Verification",
            "classification": "PHISHING",
            "action": "moved_to_trash",
            "action_status": "confirmed",
        },
    )
    assert r2.status_code == 201
    assert r2.get_json()["action"] == "moved_to_trash"

    r_sum = ext_client.get("/api/monitoring/email-summary")
    assert r_sum.status_code == 200
    summary = r_sum.get_json()["summary"]
    assert summary["total_emails_scanned"] >= 1
    assert summary["phishing_emails"] >= 1
    assert summary["moved_to_trash"] >= 1
    assert "SECRET_RAW_BODY_DO_NOT_STORE" not in str(r_sum.get_json())
