"""Flask Blueprint for multi-source, location-aware website verification (/api/url/verify, /api/verification/*)."""

from __future__ import annotations

import hmac
import os
from typing import Any, Callable, Dict, Optional, Tuple

from flask import Blueprint, jsonify, request

from integration.storage import db as storage_db
from integration.verification.decision_engine import verify_website
from integration.verification.government_restrictions import (
    approve_restriction,
    list_active_restrictions,
    list_pending_restrictions,
    reject_restriction,
    revoke_restriction,
    submit_restriction,
)
from integration.verification.intel_providers import (
    GoogleSafeBrowsingProvider,
    LocalThreatFeedProvider,
)
from integration.verification.location_service import (
    SUPPORTED_COUNTRIES,
    resolve_jurisdiction,
)

verify_bp = Blueprint("website_verification", __name__)

_URL_PREDICTOR: Optional[Callable[[str], Dict[str, Any]]] = None


def register_url_predictor(fn: Callable[[str], Dict[str, Any]]) -> None:
    global _URL_PREDICTOR
    _URL_PREDICTOR = fn


def _require_admin_auth() -> Tuple[Optional[str], Optional[Tuple[Any, int]]]:
    """
    Fail-closed authentication for government restriction admin endpoints.

    Returns (admin_identity, None) on success, or (None, (response, status_code)) on failure.
    Never trusts request-body identity fields.
    """
    expected_key = os.getenv("THREATFUSION_API_KEY", "").strip()
    if not expected_key:
        return None, (
            jsonify(
                {
                    "status": "error",
                    "error": (
                        "Administrative endpoints are disabled (fail-closed): "
                        "THREATFUSION_API_KEY is not configured."
                    ),
                }
            ),
            503,
        )

    provided = request.headers.get("X-API-Key", "").strip()
    if not provided:
        auth_header = request.headers.get("Authorization", "").strip()
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()

    if not provided or not hmac.compare_digest(provided, expected_key):
        return None, (
            jsonify(
                {
                    "status": "error",
                    "error": "Unauthorized: valid X-API-Key or Bearer token required.",
                }
            ),
            401,
        )

    return "admin:api_key", None


@verify_bp.route("/api/url/verify", methods=["POST"])
def verify_url_endpoint():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "error": "JSON payload required."}), 400

    url = str(data.get("url", "")).strip()
    if not url:
        return jsonify({"status": "error", "error": "Field 'url' is required."}), 400
    if _URL_PREDICTOR is None:
        return jsonify({"status": "error", "error": "URL ML predictor unavailable."}), 503

    try:
        result = verify_website(
            url,
            ml_predictor=_URL_PREDICTOR,
            user_country=data.get("country_code"),
            ip_country=data.get("ip_country"),
            vpn_detected=bool(data.get("vpn_detected", False)),
        )
        return jsonify(result), 200
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400


@verify_bp.route("/api/verification/providers", methods=["GET"])
def verification_providers_status():
    gsb = GoogleSafeBrowsingProvider()
    feed = LocalThreatFeedProvider()
    return jsonify(
        {
            "providers": [
                {
                    "name": gsb.name,
                    "configured": gsb.is_configured(),
                    "status": "configured" if gsb.is_configured() else "unconfigured",
                },
                {
                    "name": feed.name,
                    "configured": feed.is_configured(),
                    "status": "configured" if feed.is_configured() else "unconfigured",
                },
            ]
        }
    ), 200


@verify_bp.route("/api/verification/location", methods=["GET", "POST"])
def verification_location():
    if request.method == "GET":
        return jsonify(
            {
                "supported_countries": SUPPORTED_COUNTRIES,
                "resolved": resolve_jurisdiction(),
            }
        ), 200
    data = request.get_json(silent=True) or {}
    resolved = resolve_jurisdiction(
        user_country=data.get("country_code"),
        ip_country=data.get("ip_country"),
        vpn_detected=bool(data.get("vpn_detected", False)),
    )
    return jsonify({"supported_countries": SUPPORTED_COUNTRIES, "resolved": resolved}), 200


@verify_bp.route("/api/verification/restrictions", methods=["GET"])
def list_restrictions():
    cc = (request.args.get("country_code") or "").strip().upper()
    records = list_active_restrictions(
        country_code=None if (not cc or cc == "ALL") else cc
    )
    return jsonify({"restrictions": records, "total": len(records)}), 200


@verify_bp.route("/api/verification/restrictions/submit", methods=["POST"])
def submit_restriction_endpoint():
    admin_id, err = _require_admin_auth()
    if err is not None:
        return err
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "error": "JSON payload required."}), 400
    try:
        record = submit_restriction(data, submitted_by=admin_id)
        return jsonify({"status": "ok", "restriction": record}), 201
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400


@verify_bp.route("/api/verification/restrictions/pending", methods=["GET"])
def list_pending_restrictions_endpoint():
    _, err = _require_admin_auth()
    if err is not None:
        return err
    cc = (request.args.get("country_code") or "").strip().upper()
    records = list_pending_restrictions(
        country_code=None if (not cc or cc == "ALL") else cc
    )
    return jsonify({"restrictions": records, "total": len(records)}), 200


@verify_bp.route("/api/verification/restrictions/<restriction_id>/approve", methods=["POST"])
def approve_restriction_endpoint(restriction_id: str):
    admin_id, err = _require_admin_auth()
    if err is not None:
        return err
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "").strip()
    try:
        record = approve_restriction(restriction_id, admin_identity=admin_id, reason=reason)
        return jsonify({"status": "ok", "restriction": record}), 200
    except LookupError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 409


@verify_bp.route("/api/verification/restrictions/<restriction_id>/reject", methods=["POST"])
def reject_restriction_endpoint(restriction_id: str):
    admin_id, err = _require_admin_auth()
    if err is not None:
        return err
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "").strip()
    try:
        record = reject_restriction(restriction_id, admin_identity=admin_id, reason=reason)
        return jsonify({"status": "ok", "restriction": record}), 200
    except LookupError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 409


@verify_bp.route("/api/verification/restrictions/<restriction_id>/revoke", methods=["POST"])
def revoke_restriction_endpoint(restriction_id: str):
    admin_id, err = _require_admin_auth()
    if err is not None:
        return err
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "").strip()
    try:
        record = revoke_restriction(restriction_id, admin_identity=admin_id, reason=reason)
        return jsonify({"status": "ok", "restriction": record}), 200
    except LookupError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 409


@verify_bp.route("/api/verification/restrictions/<restriction_id>/audit", methods=["GET"])
def restriction_audit_endpoint(restriction_id: str):
    _, err = _require_admin_auth()
    if err is not None:
        return err
    record = storage_db.get_restriction(restriction_id)
    if not record:
        return jsonify({"status": "error", "error": f"Restriction '{restriction_id}' not found."}), 404
    audit_log = storage_db.get_restriction_audit_log(restriction_id)
    return jsonify({"restriction": record, "audit_log": audit_log}), 200
