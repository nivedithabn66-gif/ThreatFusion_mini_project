"""Unified ThreatFusion AI Flask backend integrating Email, URL, and Network modules."""

from __future__ import annotations

import hashlib
import importlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from flask import Blueprint, Flask, Response, jsonify, redirect, request, send_from_directory

from integration.copilot.copilot_service import copilot_bp
from integration.explainability.email_explainer import explain_email_prediction
from integration.explainability.explain_api import explain_bp, register_artifact_getters
from integration.explainability.network_explainer import explain_network_prediction
from integration.explainability.url_explainer import explain_url_prediction
from integration.extension_api import extension_bp
from integration.monitoring.event_manager import emit_scan_and_incident_updates, monitoring_bp
from integration.monitoring.websocket_manager import init_socketio
from integration.response_formatter import adapt_scan_response
from integration.security import register_security_controls
from integration.storage.db import init_db, save_tested_sample
from integration.threat_intelligence.auto_scanner import auto_bp, register_predictors
from integration.threat_intelligence.incident_manager import intel_bp, process_scan_for_intelligence
from integration.verification.verify_api import register_url_predictor, verify_bp

PROJECT_ROOT = Path(__file__).resolve().parent.parent
_MODULE_ARTIFACTS: Dict[str, Dict[str, Any]] = {}
_MODULE_PREDICTORS: Dict[str, Any] = {}

MODULE_SPECS = {
    "email": {
        "dir": PROJECT_ROOT / "email_phishing_detection",
        "bp_attr": "email_bp",
    },
    "url": {
        "dir": PROJECT_ROOT / "malicious_url_detection",
        "bp_attr": "url_bp",
    },
    "network": {
        "dir": PROJECT_ROOT / "network_intrusion_detection",
        "bp_attr": "network_bp",
    },
}


def _load_module_isolated(module_key: str) -> Tuple[Optional[Blueprint], Dict[str, Any]]:
    """Import a detection module's Blueprint and warm its artifact cache in an isolated namespace.

    Each module has its own top-level `src` and `preprocessing` packages. Isolating
    `sys.modules` during import + artifact loading prevents package name collisions and
    ensures pickled custom transformers (like URLFeatureExtractor) unpickle cleanly.
    """
    spec = MODULE_SPECS[module_key]
    mod_dir = str(spec["dir"].resolve())
    bp_attr = spec["bp_attr"]

    saved_path = list(sys.path)
    # Remove any colliding top-level 'src' or 'preprocessing' entries from sys.modules
    # while keeping a backup only if needed, then restore clean state after warmup.
    colliding_prefixes = ("src", "preprocessing", "evaluation")
    saved_modules = {
        k: v for k, v in sys.modules.items() if k == "src" or k.startswith("src.") or k == "preprocessing" or k.startswith("preprocessing.") or k == "evaluation" or k.startswith("evaluation.")
    }
    for k in list(saved_modules.keys()):
        sys.modules.pop(k, None)

    try:
        sys.path.insert(0, mod_dir)
        api_mod = importlib.import_module("src.api")
        predict_mod = importlib.import_module("src.predict")

        # Warm artifact cache inside this module's isolated import context
        artifacts = predict_mod.load_artifacts()
        _MODULE_ARTIFACTS[module_key] = artifacts
        if module_key == "email":
            _MODULE_PREDICTORS["email"] = predict_mod.predict_email
        elif module_key == "url":
            _MODULE_PREDICTORS["url"] = predict_mod.predict_url
        elif module_key == "network":
            _MODULE_PREDICTORS["network"] = predict_mod.predict
        cfg = artifacts.get("model_config", {})
        bp = getattr(api_mod, bp_attr)

        if module_key == "network":
            best_bin = cfg.get("best_binary_model", "XGBoost")
            model_ver = cfg.get("model_versions", {}).get(best_bin, "network_xgb_v1")
        else:
            model_ver = cfg.get("model_version", "unknown")

        status_info = {
            "available": True,
            "status": "healthy",
            "model_version": model_ver,
        }
        return bp, status_info
    except Exception as exc:
        return None, {
            "available": False,
            "status": "unavailable",
            "model_version": None,
            "error": str(exc),
        }
    finally:
        sys.path[:] = saved_path
        # Clear colliding module entries so the next module loads cleanly
        for k in list(sys.modules.keys()):
            if any(k == p or k.startswith(f"{p}.") for p in colliding_prefixes):
                sys.modules.pop(k, None)


def create_unified_app() -> Flask:
    """Create and configure the unified ThreatFusion AI Flask application."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB request cap
    init_db()
    register_security_controls(app)

    module_status: Dict[str, Dict[str, Any]] = {}
    for mod_key in ("email", "url", "network"):
        bp, info = _load_module_isolated(mod_key)
        module_status[mod_key] = info
        if bp is not None:
            app.register_blueprint(bp)

    register_artifact_getters({k: (lambda key=k: _MODULE_ARTIFACTS[key]) for k in _MODULE_ARTIFACTS})
    register_predictors(_MODULE_PREDICTORS)
    if "url" in _MODULE_PREDICTORS:
        register_url_predictor(_MODULE_PREDICTORS["url"])
    app.register_blueprint(intel_bp)
    app.register_blueprint(auto_bp)
    app.register_blueprint(explain_bp)
    app.register_blueprint(copilot_bp)
    app.register_blueprint(monitoring_bp)
    app.register_blueprint(extension_bp)
    app.register_blueprint(verify_bp)
    init_socketio(app)

    app.config["THREATFUSION_MODULE_STATUS"] = module_status

    @app.route("/", methods=["GET"])
    def index():
        """Root landing endpoint listing available ThreatFusion AI API endpoints."""
        statuses = app.config.get("THREATFUSION_MODULE_STATUS", {})
        return jsonify(
            {
                "service": "ThreatFusion AI Unified Backend",
                "status": "running",
                "endpoints": {
                    "unified_health": "GET /api/health",
                    "email_health": "GET /api/email/health",
                    "email_scan": "POST /api/email/scan",
                    "url_health": "GET /api/url/health",
                    "url_scan": "POST /api/url/scan",
                    "network_health": "GET /api/network/health",
                    "network_scan": "POST /api/network/scan",
                },
                "modules": statuses,
            }
        ), 200

    @app.route("/extension-dashboard", methods=["GET"])
    @app.route("/extension-dashboard/", methods=["GET"])
    def extension_dashboard_index():
        return redirect("/extension-dashboard/dashboard/dashboard.html")

    @app.route("/extension-dashboard/<path:filename>", methods=["GET"])
    def extension_dashboard_files(filename: str):
        return send_from_directory(PROJECT_ROOT / "chrome_extension", filename)

    @app.route("/email-dashboard", methods=["GET"])
    @app.route("/email-dashboard/", methods=["GET"])
    def email_dashboard_index():
        return redirect("/email-dashboard/dashboard.html")

    @app.route("/email-dashboard/<path:filename>", methods=["GET"])
    def email_dashboard_files(filename: str):
        return send_from_directory(PROJECT_ROOT / "email_scanning_dashboard", filename)

    @app.route("/api/health", methods=["GET"])
    def unified_health():
        """Report unified backend status and independent per-module model availability."""
        statuses = app.config.get("THREATFUSION_MODULE_STATUS", {})
        all_ok = all(v.get("available", False) for v in statuses.values())
        any_ok = any(v.get("available", False) for v in statuses.values())
        overall = "healthy" if all_ok else ("degraded" if any_ok else "unhealthy")
        code = 200 if any_ok else 503
        return jsonify(
            {
                "service": "ThreatFusion AI Unified Backend",
                "status": overall,
                "modules": statuses,
            }
        ), code

    @app.after_request
    def adapt_unified_scan_contract(response: Response) -> Response:
        """Normalize 200 OK scan responses to guarantee the shared ThreatFusion contract."""
        path = request.path or ""
        route_module_map = {
            "/api/email/scan": "email",
            "/api/url/scan": "url",
            "/api/network/scan": "network",
        }
        mod_name = route_module_map.get(path)
        if mod_name and response.status_code == 200 and response.is_json:
            payload = response.get_json(silent=True)
            if isinstance(payload, dict):
                adapted = adapt_scan_response(payload, mod_name)

                # URL scan: expose consistent user-facing classification while preserving raw ML output.
                if mod_name == "url" and request.is_json:
                    req_json = request.get_json(silent=True) or {}
                    raw_url = req_json.get("url", "")
                    if isinstance(raw_url, str) and raw_url.strip() and "results" not in adapted:
                        predictor = _MODULE_PREDICTORS.get("url")
                        if predictor:
                            try:
                                from integration.verification.decision_engine import verify_website
                                v = verify_website(
                                    raw_url,
                                    ml_predictor=predictor,
                                    user_country=req_json.get("country_code"),
                                    ip_country=req_json.get("ip_country"),
                                    vpn_detected=bool(req_json.get("vpn_detected", False)),
                                )
                                ml_pred = adapted.get("prediction")
                                ml_conf = adapted.get("confidence")
                                ml_reasons = adapted.get("reasons", [])
                                adapted["ml_prediction"] = ml_pred
                                adapted["ml_confidence"] = ml_conf
                                adapted["ml_reasons"] = ml_reasons
                                adapted["classification"] = v.get("classification")
                                adapted["user_label"] = v.get("user_label")
                                adapted["final_decision"] = v.get("final_decision")
                                # Keep legacy `prediction` as ML prediction for backward compatibility.
                                # User-facing label is exposed as user_label/classification/final_decision.
                                adapted["prediction"] = ml_pred
                                adapted["verification_reason"] = v.get("reason")
                                adapted["verification_evidence_sources"] = v.get("evidence_sources", [])
                                adapted["threat_intel_status"] = v.get("threat_intel_status")
                                adapted["trust_assessment"] = v.get("trust_assessment")
                                adapted["restriction_details"] = v.get("restriction_details")
                                adapted["applicable_jurisdiction"] = v.get("applicable_jurisdiction")
                                adapted["reasons"] = [v.get("reason")] + [r for r in ml_reasons if r]
                            except Exception:
                                # Fallback: map raw ML prediction to user-facing label without fabricating verification.
                                ml = str(adapted.get("prediction", "")).upper()
                                mapped = "LEGITIMATE" if ml == "BENIGN" else ("NOT LEGITIMATE" if ml == "PHISHING" else ("SUSPICIOUS" if ml == "UNCERTAIN" else "UNVERIFIED"))
                                adapted.setdefault("ml_prediction", adapted.get("prediction"))
                                adapted.setdefault("ml_confidence", adapted.get("confidence"))
                                adapted["classification"] = "UNVERIFIED" if mapped == "UNVERIFIED" else ("SUSPICIOUS" if mapped == "SUSPICIOUS" else ("MALICIOUS" if mapped == "NOT LEGITIMATE" else "SAFE"))
                                adapted["user_label"] = mapped
                                adapted["final_decision"] = adapted["classification"]
                                adapted["prediction"] = mapped
                response.set_data(json.dumps(adapted))
                response.mimetype = "application/json"

                # Ingest into Threat Intelligence, Explainability, SQLite, and Live SOC Feed
                try:
                    raw_input: Any = None
                    target_summary = ""
                    explainability = None
                    arts = _MODULE_ARTIFACTS.get(mod_name)

                    if mod_name == "url" and request.is_json:
                        req_json = request.get_json(silent=True) or {}
                        raw_input = req_json.get("url", "")
                        target_summary = str(raw_input)[:120]
                        if arts and isinstance(raw_input, str) and raw_input.strip():
                            explainability = explain_url_prediction(raw_input, arts)
                    elif mod_name == "email" and request.is_json:
                        req_json = request.get_json(silent=True) or {}
                        raw_input = (
                            req_json.get("email_text")
                            or req_json.get("text")
                            or req_json.get("email")
                            or f"{req_json.get('subject', '')} {req_json.get('body', '')}".strip()
                        )
                        if arts and isinstance(raw_input, str) and raw_input.strip():
                            explainability = explain_email_prediction(raw_input, arts)
                    elif mod_name == "network" and request.is_json:
                        req_json = request.get_json(silent=True)
                        if isinstance(req_json, dict) and "flows" not in req_json:
                            raw_input = req_json
                            target_summary = f"Port {req_json.get('Destination Port', '?')}"
                            if arts:
                                explainability = explain_network_prediction(req_json, arts)

                    intel_res = process_scan_for_intelligence(
                        module=mod_name,
                        raw_input=raw_input,
                        response_payload=adapted,
                        explainability=explainability,
                        target_summary=target_summary,
                    )
                    emit_scan_and_incident_updates(intel_res)

                    if raw_input is not None:
                        if mod_name == "email":
                            digest = hashlib.sha256(str(raw_input).encode("utf-8", errors="ignore")).hexdigest()
                            preview = f"email_sha256:{digest[:12]} ({len(str(raw_input))} chars)"
                            stored = {
                                "sha256": digest,
                                "top_tokens": [f.get("feature") for f in (explainability or {}).get("top_features", [])[:10]],
                            }
                        elif mod_name == "url":
                            preview = str(raw_input)[:140]
                            stored = {"url": str(raw_input)}
                        else:
                            preview = target_summary or "Network flow"
                            stored = raw_input if isinstance(raw_input, dict) else {"flow": raw_input}
                        save_tested_sample(
                            {
                                "sample_id": f"SMP-{uuid.uuid4().hex[:10].upper()}",
                                "module": mod_name,
                                "input_preview": preview,
                                "payload": stored,
                                "prediction": adapted["prediction"],
                                "risk_score": adapted["risk_score"],
                                "analyst_label": None,
                                "model_version": adapted["model_version"],
                                "created_at": datetime.now(timezone.utc).isoformat(),
                            }
                        )
                except Exception:
                    pass
        return response

    @app.errorhandler(413)
    def handle_too_large(_err):
        return jsonify({"status": "error", "error": "Request payload exceeds 50 MB limit."}), 413

    return app
