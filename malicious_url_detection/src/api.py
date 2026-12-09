"""Flask Blueprint and standalone app factory for ThreatFusion AI Malicious URL Detection."""

from __future__ import annotations

from flask import Blueprint, Flask, jsonify, request

from src.predict import load_artifacts, predict_url

url_bp = Blueprint("url_detection", __name__)


@url_bp.route("/api/url/health", methods=["GET"])
def url_health():
    """Health check verifying URL model availability and version."""
    try:
        artifacts = load_artifacts()
        cfg = artifacts["model_config"]
        return jsonify(
            {
                "module": "url",
                "status": "healthy",
                "model_version": cfg.get("model_version", "unknown"),
                "best_model": cfg.get("best_model_name", "unknown"),
                "n_features": cfg.get("n_features", 0),
            }
        ), 200
    except Exception as exc:
        return jsonify({"module": "url", "status": "unhealthy", "error": str(exc)}), 500


@url_bp.route("/api/url/scan", methods=["POST"])
def scan_url():
    """Scan a submitted URL (or list of URLs) and return the common ThreatFusion JSON contract."""
    if not request.is_json:
        return jsonify(
            {
                "module": "url",
                "error": "Request Content-Type must be application/json with a 'url' field.",
            }
        ), 400

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"module": "url", "error": "Malformed JSON payload."}), 400

    if "urls" in payload:
        try:
            results = predict_url(payload["urls"])
            return jsonify({"module": "url", "results": results}), 200
        except (ValueError, TypeError) as exc:
            return jsonify({"module": "url", "error": str(exc)}), 400

    if "url" not in payload:
        return jsonify({"module": "url", "error": "Missing required field 'url'."}), 400

    try:
        result = predict_url(payload["url"])
        return jsonify(result), 200
    except (ValueError, TypeError) as exc:
        return jsonify({"module": "url", "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"module": "url", "error": f"Internal prediction error: {exc}"}), 500


def create_app() -> Flask:
    """Create a standalone Flask app with the URL detection blueprint registered."""
    app = Flask(__name__)
    app.register_blueprint(url_bp)
    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=5002, debug=False)
