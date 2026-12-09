"""Unified ThreatFusion AI Flask backend integrating Email, URL, and Network modules."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from flask import Blueprint, Flask, Response, jsonify, request

from integration.response_formatter import adapt_scan_response

PROJECT_ROOT = Path(__file__).resolve().parent.parent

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

    module_status: Dict[str, Dict[str, Any]] = {}
    for mod_key in ("email", "url", "network"):
        bp, info = _load_module_isolated(mod_key)
        module_status[mod_key] = info
        if bp is not None:
            app.register_blueprint(bp)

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
                response.set_data(json.dumps(adapted))
                response.mimetype = "application/json"
        return response

    @app.errorhandler(413)
    def handle_too_large(_err):
        return jsonify({"status": "error", "error": "Request payload exceeds 50 MB limit."}), 413

    return app
