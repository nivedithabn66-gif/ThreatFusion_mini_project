"""Regression tests for Step 2B: Evidence-Backed Government Restriction Registry."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from integration.unified_api import create_unified_app
from integration.verification.government_restrictions import (
    expire_outdated_restrictions,
)


def _sample_payload(**overrides):
    now = datetime.now(timezone.utc)
    base = {
        "country_code": "IN",
        "authority": "Ministry of Electronics and Information Technology (MeitY)",
        "legal_basis": "Section 69A of the Information Technology Act, 2000",
        "order_reference": "MeitY-69A-2026-001",
        "source_url": "https://www.meity.gov.in/official-orders/2026-001.pdf",
        "document_sha256": hashlib.sha256(b"official-meity-order-2026-001").hexdigest(),
        "scope": "domain",
        "target": "restricted-registry-test.example",
        "effective_date": (now - timedelta(days=1)).isoformat(),
        "expires_at": (now + timedelta(days=30)).isoformat(),
    }
    base.update(overrides)
    return base


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    db_path = tmp_path / "test_registry.db"
    gov_path = tmp_path / "nonexistent_gov.json"
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(db_path))
    monkeypatch.setenv("THREATFUSION_GOV_RESTRICTIONS_PATH", str(gov_path))
    monkeypatch.setenv("THREATFUSION_API_KEY", "test-admin-secret-key-2b")
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    app = create_unified_app()
    app.config["TESTING"] = True
    return app.test_client()


def _headers(key="test-admin-secret-key-2b"):
    return {"X-API-Key": key}


def test_admin_endpoints_fail_closed_when_api_key_unset(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(tmp_path / "no_key.db"))
    monkeypatch.delenv("THREATFUSION_API_KEY", raising=False)
    app = create_unified_app()
    app.config["TESTING"] = True
    client = app.test_client()

    r_sub = client.post("/api/verification/restrictions/submit", json=_sample_payload())
    r_pend = client.get("/api/verification/restrictions/pending")
    r_app = client.post("/api/verification/restrictions/RESTR-1/approve", json={})
    r_rej = client.post("/api/verification/restrictions/RESTR-1/reject", json={})
    r_rev = client.post("/api/verification/restrictions/RESTR-1/revoke", json={})
    r_aud = client.get("/api/verification/restrictions/RESTR-1/audit")

    for resp in (r_sub, r_pend, r_app, r_rej, r_rev, r_aud):
        assert resp.status_code == 503
        assert "fail-closed" in resp.get_json()["error"].lower()


def test_admin_endpoints_require_valid_api_key(isolated_env):
    r1 = isolated_env.post("/api/verification/restrictions/submit", json=_sample_payload())
    r2 = isolated_env.get("/api/verification/restrictions/pending", headers={"X-API-Key": "wrong"})
    r3 = isolated_env.post("/api/verification/restrictions/RESTR-1/approve", headers={"Authorization": "Bearer wrong"})
    assert r1.status_code == 401
    assert r2.status_code == 401
    assert r3.status_code == 401


@pytest.mark.parametrize(
    "bad_override",
    [
        {"country_code": "ZZ"},
        {"authority": ""},
        {"legal_basis": "   "},
        {"order_reference": ""},
        {"source_url": "ftp://invalid.example/doc.pdf"},
        {"document_sha256": "not-a-sha256"},
        {"scope": "ip"},
        {"scope": "url", "target": "no-scheme.example/path"},
        {"scope": "domain", "target": "not a domain!"},
        {
            "effective_date": "2026-06-01T00:00:00+00:00",
            "expires_at": "2026-05-01T00:00:00+00:00",
        },
    ],
)
def test_submission_validation_rejects_invalid_inputs(isolated_env, bad_override):
    resp = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(**bad_override),
        headers=_headers(),
    )
    assert resp.status_code == 400
    assert resp.get_json()["status"] == "error"


def test_submit_enters_pending_review_and_never_auto_blocks(isolated_env):
    sub = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(),
        headers=_headers(),
    )
    assert sub.status_code == 201
    restr = sub.get_json()["restriction"]
    assert restr["review_status"] == "PENDING_REVIEW"
    assert restr["approved_by"] is None
    assert restr["submitted_by"] == "admin:api_key"

    pending = isolated_env.get(
        "/api/verification/restrictions/pending?country_code=IN",
        headers=_headers(),
    )
    assert pending.status_code == 200
    assert any(r["restriction_id"] == restr["restriction_id"] for r in pending.get_json()["restrictions"])

    verify = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://restricted-registry-test.example/page", "country_code": "IN"},
        headers=_headers(),
    )
    assert verify.status_code == 200
    assert verify.get_json()["classification"] != "GOVERNMENT_RESTRICTED"


def test_approve_workflow_derives_admin_identity_and_enforces_jurisdiction_and_scope(isolated_env):
    sub = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(approved_by="spoofed_attacker"),
        headers=_headers(),
    )
    rid = sub.get_json()["restriction"]["restriction_id"]

    app_resp = isolated_env.post(
        f"/api/verification/restrictions/{rid}/approve",
        json={"approved_by": "spoofed_attacker", "reason": "Verified MeitY gazette order"},
        headers=_headers(),
    )
    assert app_resp.status_code == 200
    approved = app_resp.get_json()["restriction"]
    assert approved["review_status"] == "APPROVED"
    assert approved["approved_by"] == "admin:api_key"

    # Blocks domain and subdomain in IN
    v_in = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://sub.restricted-registry-test.example/login", "country_code": "IN"},
        headers=_headers(),
    )
    assert v_in.status_code == 200
    body_in = v_in.get_json()
    assert body_in["classification"] == "GOVERNMENT_RESTRICTED"
    assert body_in["restriction_details"]["order_reference"] == "MeitY-69A-2026-001"
    assert body_in["restriction_details"]["review_status"] == "APPROVED"

    # Does NOT block in US
    v_us = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://restricted-registry-test.example/", "country_code": "US"},
        headers=_headers(),
    )
    assert v_us.status_code == 200
    assert v_us.get_json()["classification"] != "GOVERNMENT_RESTRICTED"


def test_url_scope_only_matches_exact_normalized_url(isolated_env):
    sub = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(
            scope="url",
            target="https://exact-scope-test.example/blocked-path",
            order_reference="HC-DEL-2026-44",
        ),
        headers=_headers(),
    )
    rid = sub.get_json()["restriction"]["restriction_id"]
    isolated_env.post(f"/api/verification/restrictions/{rid}/approve", json={}, headers=_headers())

    v_hit = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://exact-scope-test.example/blocked-path/", "country_code": "IN"},
        headers=_headers(),
    )
    v_miss = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://exact-scope-test.example/other-path", "country_code": "IN"},
        headers=_headers(),
    )
    assert v_hit.get_json()["classification"] == "GOVERNMENT_RESTRICTED"
    assert v_miss.get_json()["classification"] != "GOVERNMENT_RESTRICTED"


def test_future_effective_date_not_active_until_effective(isolated_env):
    future_eff = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    future_exp = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    sub = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(
            target="future-effective.example",
            effective_date=future_eff,
            expires_at=future_exp,
        ),
        headers=_headers(),
    )
    rid = sub.get_json()["restriction"]["restriction_id"]
    isolated_env.post(f"/api/verification/restrictions/{rid}/approve", json={}, headers=_headers())

    v = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://future-effective.example/", "country_code": "IN"},
        headers=_headers(),
    )
    assert v.get_json()["classification"] != "GOVERNMENT_RESTRICTED"


def test_reject_and_revoke_lifecycle_and_audit_trail(isolated_env):
    # 1. Reject flow
    s1 = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(target="rejected-site.example"),
        headers=_headers(),
    )
    rid1 = s1.get_json()["restriction"]["restriction_id"]
    rej = isolated_env.post(
        f"/api/verification/restrictions/{rid1}/reject",
        json={"reason": "Hash mismatch with official gazette"},
        headers=_headers(),
    )
    assert rej.status_code == 200
    assert rej.get_json()["restriction"]["review_status"] == "REJECTED"

    # Cannot approve after reject -> 409
    dup = isolated_env.post(f"/api/verification/restrictions/{rid1}/approve", json={}, headers=_headers())
    assert dup.status_code == 409

    # 2. Approve -> Revoke flow
    s2 = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(target="revoked-site.example"),
        headers=_headers(),
    )
    rid2 = s2.get_json()["restriction"]["restriction_id"]
    isolated_env.post(f"/api/verification/restrictions/{rid2}/approve", json={}, headers=_headers())
    rev = isolated_env.post(
        f"/api/verification/restrictions/{rid2}/revoke",
        json={"reason": "Court stay order"},
        headers=_headers(),
    )
    assert rev.status_code == 200
    assert rev.get_json()["restriction"]["review_status"] == "REVOKED"

    v_after = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://revoked-site.example/", "country_code": "IN"},
        headers=_headers(),
    )
    assert v_after.get_json()["classification"] != "GOVERNMENT_RESTRICTED"

    aud = isolated_env.get(f"/api/verification/restrictions/{rid2}/audit", headers=_headers())
    assert aud.status_code == 200
    actions = [e["action"] for e in aud.get_json()["audit_log"]]
    assert actions == ["SUBMIT", "APPROVE", "REVOKE"]


def test_idempotent_expiration_and_audit_entry(isolated_env):
    now = datetime.now(timezone.utc)
    sub = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(
            target="expiring-site.example",
            effective_date=(now - timedelta(days=10)).isoformat(),
            expires_at=(now + timedelta(hours=1)).isoformat(),
        ),
        headers=_headers(),
    )
    rid = sub.get_json()["restriction"]["restriction_id"]
    isolated_env.post(f"/api/verification/restrictions/{rid}/approve", json={}, headers=_headers())

    # Simulate time past expires_at
    future_now = (now + timedelta(hours=2)).isoformat()
    count1 = expire_outdated_restrictions(now_iso=future_now)
    count2 = expire_outdated_restrictions(now_iso=future_now)
    assert count1 == 1
    assert count2 == 0  # idempotent: no duplicate expiration

    aud = isolated_env.get(f"/api/verification/restrictions/{rid}/audit", headers=_headers())
    data = aud.get_json()
    assert data["restriction"]["review_status"] == "EXPIRED"
    assert [e["action"] for e in data["audit_log"]] == ["SUBMIT", "APPROVE", "AUTO_EXPIRE"]

    v = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://expiring-site.example/", "country_code": "IN"},
        headers=_headers(),
    )
    assert v.get_json()["classification"] != "GOVERNMENT_RESTRICTED"


def test_conflicting_active_restrictions_degrade_to_unverified(isolated_env):
    s1 = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(
            target="conflict-site.example",
            authority="Authority A",
            order_reference="ORD-A-1",
        ),
        headers=_headers(),
    )
    s2 = isolated_env.post(
        "/api/verification/restrictions/submit",
        json=_sample_payload(
            target="conflict-site.example",
            authority="Authority B",
            order_reference="ORD-B-2",
        ),
        headers=_headers(),
    )
    rid1 = s1.get_json()["restriction"]["restriction_id"]
    rid2 = s2.get_json()["restriction"]["restriction_id"]
    isolated_env.post(f"/api/verification/restrictions/{rid1}/approve", json={}, headers=_headers())
    isolated_env.post(f"/api/verification/restrictions/{rid2}/approve", json={}, headers=_headers())

    v = isolated_env.post(
        "/api/url/verify",
        json={"url": "https://conflict-site.example/", "country_code": "IN"},
        headers=_headers(),
    )
    assert v.status_code == 200
    body = v.get_json()
    assert body["classification"] == "UNVERIFIED"
    assert body["threat_intel_status"] == "conflicting_government_restrictions"
