"""
Evidence-backed Government & Court Restriction Registry (Step 2B).

Manages jurisdiction-specific official restrictions in SQLite with:
- Strict evidence validation (official authority, legal basis, order reference,
  source URL, SHA-256 document hash, scope, target, effective/expiry dates)
- Mandatory PENDING_REVIEW workflow (no auto-approval from ML or threat feeds)
- Transactional audit logging (SUBMIT, APPROVE, REJECT, REVOKE, AUTO_EXPIRE)
- Idempotent expiration of outdated APPROVED records
- Conservative conflict handling (conflicting matches -> UNVERIFIED)
- Backward-compatible support for THREATFUSION_GOV_RESTRICTIONS_PATH JSON fixtures
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from integration.storage import db as storage_db
from integration.verification.location_service import SUPPORTED_COUNTRIES

DEFAULT_RESTRICTIONS_PATH = (
    Path(__file__).resolve().parents[1] / "data" / "gov_restrictions.json"
)

ALLOWED_REVIEW_STATUSES = {
    "PENDING_REVIEW",
    "APPROVED",
    "REVOKED",
    "EXPIRED",
    "REJECTED",
}

ALLOWED_SCOPES = {"url", "domain"}

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10].upper()}"


def _parse_iso_datetime(value: str, field_name: str) -> datetime:
    raw = (value or "").strip()
    if not raw:
        raise ValueError(f"'{field_name}' is required.")
    if len(raw) == 10 and re.match(r"^\d{4}-\d{2}-\d{2}$", raw):
        raw = f"{raw}T00:00:00+00:00"
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"'{field_name}' must be a valid ISO-8601 date/datetime.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_url_for_match(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = (parsed.path or "/").rstrip("/") or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{host}{path}{query}"


def _normalize_target(scope: str, target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        raise ValueError("'target' is required.")
    if scope == "url":
        if "://" not in raw:
            raise ValueError("For scope='url', 'target' must include http:// or https://.")
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("For scope='url', 'target' must be a valid HTTP/HTTPS URL.")
        return _normalize_url_for_match(raw)
    # scope == "domain"
    host = raw.lower()
    if "://" in host:
        parsed = urlparse(host)
        host = (parsed.hostname or "").lower()
    host = host.split("/")[0].split(":")[0].rstrip(".")
    if not host or not _DOMAIN_RE.match(host):
        raise ValueError("For scope='domain', 'target' must be a valid domain name.")
    return host


def validate_restriction_submission(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validate and normalize a government restriction submission payload.

    Presence of source_url and document_sha256 is required for evidence tracking
    but is NEVER treated as proof of official authenticity; all submissions
    enter PENDING_REVIEW and require authenticated admin approval.
    """
    if not isinstance(payload, dict):
        raise ValueError("Submission payload must be a JSON object.")

    country_code = str(payload.get("country_code") or "").strip().upper()
    if country_code not in SUPPORTED_COUNTRIES:
        raise ValueError(
            f"Unsupported 'country_code': '{country_code}'. "
            f"Supported: {sorted(SUPPORTED_COUNTRIES.keys())}"
        )

    authority = str(payload.get("authority") or "").strip()
    if not authority:
        raise ValueError("'authority' is required.")

    legal_basis = str(payload.get("legal_basis") or "").strip()
    if not legal_basis:
        raise ValueError("'legal_basis' is required.")

    order_reference = str(payload.get("order_reference") or "").strip()
    if not order_reference:
        raise ValueError("'order_reference' is required.")

    source_url = str(payload.get("source_url") or "").strip()
    parsed_src = urlparse(source_url)
    if parsed_src.scheme.lower() not in {"http", "https"} or not parsed_src.hostname:
        raise ValueError("'source_url' must be a valid http:// or https:// URL.")

    document_sha256 = str(payload.get("document_sha256") or "").strip().lower()
    if not _SHA256_RE.match(document_sha256):
        raise ValueError("'document_sha256' must be a 64-character hexadecimal SHA-256 hash.")

    scope = str(payload.get("scope") or "").strip().lower()
    if scope not in ALLOWED_SCOPES:
        raise ValueError(f"'scope' must be one of {sorted(ALLOWED_SCOPES)}.")

    target = _normalize_target(scope, str(payload.get("target") or ""))

    effective_dt = _parse_iso_datetime(
        str(payload.get("effective_date") or ""), "effective_date"
    )

    expires_raw = payload.get("expires_at")
    expires_iso: Optional[str] = None
    if expires_raw is not None and str(expires_raw).strip() != "":
        expires_dt = _parse_iso_datetime(str(expires_raw), "expires_at")
        if expires_dt <= effective_dt:
            raise ValueError("'expires_at' must be strictly after 'effective_date'.")
        expires_iso = expires_dt.isoformat()

    return {
        "country_code": country_code,
        "authority": authority,
        "legal_basis": legal_basis,
        "order_reference": order_reference,
        "source_url": source_url,
        "document_sha256": document_sha256,
        "scope": scope,
        "target": target,
        "effective_date": effective_dt.isoformat(),
        "expires_at": expires_iso,
    }


def submit_restriction(payload: Dict[str, Any], submitted_by: str) -> Dict[str, Any]:
    """Validate and insert a new restriction in PENDING_REVIEW status with audit log."""
    cleaned = validate_restriction_submission(payload)
    now = _utc_now_iso()
    restriction_id = _new_id("RESTR")
    record = {
        "restriction_id": restriction_id,
        **cleaned,
        "review_status": "PENDING_REVIEW",
        "submitted_by": submitted_by,
        "approved_by": None,
        "created_at": now,
        "updated_at": now,
    }
    audit_entry = {
        "audit_id": _new_id("AUD"),
        "restriction_id": restriction_id,
        "action": "SUBMIT",
        "performed_by": submitted_by,
        "timestamp": now,
        "previous_status": None,
        "new_status": "PENDING_REVIEW",
        "reason": str(payload.get("reason") or "Submitted for administrative review."),
    }
    storage_db.insert_restriction_with_audit(record, audit_entry)
    return record


def approve_restriction(
    restriction_id: str, admin_identity: str, reason: str = ""
) -> Dict[str, Any]:
    return storage_db.transition_restriction_status(
        restriction_id=restriction_id,
        new_status="APPROVED",
        action="APPROVE",
        performed_by=admin_identity,
        audit_id=_new_id("AUD"),
        timestamp=_utc_now_iso(),
        reason=reason or "Approved by authenticated administrator.",
        approved_by=admin_identity,
        expected_previous_statuses=["PENDING_REVIEW"],
    )


def reject_restriction(
    restriction_id: str, admin_identity: str, reason: str = ""
) -> Dict[str, Any]:
    return storage_db.transition_restriction_status(
        restriction_id=restriction_id,
        new_status="REJECTED",
        action="REJECT",
        performed_by=admin_identity,
        audit_id=_new_id("AUD"),
        timestamp=_utc_now_iso(),
        reason=reason or "Rejected by authenticated administrator.",
        expected_previous_statuses=["PENDING_REVIEW"],
    )


def revoke_restriction(
    restriction_id: str, admin_identity: str, reason: str = ""
) -> Dict[str, Any]:
    return storage_db.transition_restriction_status(
        restriction_id=restriction_id,
        new_status="REVOKED",
        action="REVOKE",
        performed_by=admin_identity,
        audit_id=_new_id("AUD"),
        timestamp=_utc_now_iso(),
        reason=reason or "Revoked by authenticated administrator.",
        expected_previous_statuses=["APPROVED", "PENDING_REVIEW"],
    )


def expire_outdated_restrictions(now_iso: Optional[str] = None) -> int:
    """Idempotently expire APPROVED restrictions past expires_at and audit each."""
    ts = now_iso or _utc_now_iso()
    return storage_db.expire_outdated_restrictions(ts, lambda: _new_id("AUD"))


def list_pending_restrictions(country_code: Optional[str] = None) -> List[Dict[str, Any]]:
    return storage_db.list_restrictions(
        country_code=country_code, review_status="PENDING_REVIEW"
    )


def _load_fixture_records() -> List[Dict[str, Any]]:
    """Load optional JSON fixture records (used by legacy/test fixtures)."""
    path_str = os.getenv("THREATFUSION_GOV_RESTRICTIONS_PATH")
    path = Path(path_str) if path_str else DEFAULT_RESTRICTIONS_PATH
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("restrictions"), list):
            return data["restrictions"]
    except Exception:
        return []
    return []


def _is_record_effective_and_approved(record: Dict[str, Any], now_iso: str) -> bool:
    review_status = str(record.get("review_status") or "").strip().upper()
    if review_status:
        if review_status != "APPROVED":
            return False
    else:
        # Backward compatibility for JSON fixtures using status="active"
        if str(record.get("status") or "").lower() != "active":
            return False

    effective_date = str(record.get("effective_date") or "").strip()
    if effective_date:
        try:
            eff_dt = _parse_iso_datetime(effective_date, "effective_date")
            now_dt = _parse_iso_datetime(now_iso, "now")
            if eff_dt > now_dt:
                return False
        except ValueError:
            return False

    expires_at = record.get("expires_at")
    if expires_at is not None and str(expires_at).strip() != "":
        try:
            exp_dt = _parse_iso_datetime(str(expires_at), "expires_at")
            now_dt = _parse_iso_datetime(now_iso, "now")
            if exp_dt <= now_dt:
                return False
        except ValueError:
            return False

    return True


def list_active_restrictions(country_code: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return effective, unexpired APPROVED restrictions (SQLite + optional JSON fixture)."""
    now_iso = _utc_now_iso()
    expire_outdated_restrictions(now_iso)

    db_records = storage_db.list_restrictions(
        country_code=country_code, review_status="APPROVED"
    )
    fixture_records = _load_fixture_records()
    combined = db_records + fixture_records

    out: List[Dict[str, Any]] = []
    for rec in combined:
        if country_code and str(rec.get("country_code") or "").upper() != country_code.upper():
            continue
        if _is_record_effective_and_approved(rec, now_iso):
            out.append(rec)
    return out


def _matches_target(rec: Dict[str, Any], norm_url: str, host: str) -> bool:
    scope = str(rec.get("scope") or "domain").lower()
    target = str(rec.get("target") or "").strip()
    if not target:
        return False
    if scope == "url":
        return norm_url == _normalize_url_for_match(target)
    if scope == "domain":
        target_domain = target.lower().lstrip("*.")
        return host == target_domain or host.endswith(f".{target_domain}")
    return False


def check_government_restriction(url: str, country_code: str) -> Optional[Dict[str, Any]]:
    """
    Check if a URL matches any APPROVED, effective, unexpired official restriction
    for the user's jurisdiction.

    Collects ALL matching records. If multiple conflicting records match, returns
    a conflict descriptor so the decision engine degrades conservatively to UNVERIFIED.
    """
    cc = (country_code or "").strip().upper()
    if not cc:
        return None

    norm_url = _normalize_url_for_match(url)
    parsed = urlparse(norm_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None

    records = list_active_restrictions(country_code=cc)
    matches: List[Dict[str, Any]] = []

    for rec in records:
        if _matches_target(rec, norm_url, host):
            matches.append(
                {
                    "restriction_id": rec.get("restriction_id", ""),
                    "country_code": cc,
                    "authority": rec.get("authority", "Official Government Authority"),
                    "legal_basis": rec.get("legal_basis", ""),
                    "order_reference": rec.get("order_reference", ""),
                    "source_url": rec.get("source_url", ""),
                    "document_sha256": rec.get("document_sha256", ""),
                    "scope": str(rec.get("scope") or "domain").lower(),
                    "target": rec.get("target", ""),
                    "review_status": rec.get("review_status") or "APPROVED",
                    "effective_date": rec.get("effective_date", ""),
                    "expires_at": rec.get("expires_at"),
                }
            )

    if not matches:
        return None

    if len(matches) == 1:
        return matches[0]

    distinct_signatures = {
        (m["authority"], m["order_reference"], m["scope"], m["legal_basis"])
        for m in matches
    }
    if len(distinct_signatures) > 1:
        return {
            "conflict": True,
            "country_code": cc,
            "reason": (
                f"Conflicting official restriction records ({len(matches)} matches) "
                f"found for jurisdiction {cc}; conservative verification required."
            ),
            "evidence_sources": sorted({m["authority"] for m in matches}),
            "matches": matches,
        }

    return matches[0]
