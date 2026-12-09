"""Flask Blueprint and standalone app factory for ThreatFusion AI Email Phishing Detection."""

from __future__ import annotations

from flask import Blueprint, Flask, jsonify, request

from src.predict import load_artifacts, predict_email

email_bp = Blueprint("email_detection", __name__)


@email_bp.route("/api/email/health", methods=["GET"])
def email_health():
    """Health check verifying email model availability and version."""
    try:
        artifacts = load_artifacts()
        cfg = artifacts["model_config"]
        return jsonify(
            {
                "module": "email",
                "status": "healthy",
                "best_model": cfg.get("best_model_name", "unknown"),
                "model_version": cfg.get("model_version", "unknown"),
            }
        ), 200
    except Exception as exc:
        return jsonify({"module": "email", "status": "unhealthy", "error": str(exc)}), 500


@email_bp.route("/api/email/scan", methods=["POST"])
def scan_email():
    """Scan submitted email text (or subject + body) and return the ThreatFusion JSON contract.

    Does not log or expose submitted email contents.
    """
    if not request.is_json:
        return jsonify(
            {
                "module": "email",
                "error": "Request Content-Type must be application/json.",
            }
        ), 400

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"module": "email", "error": "Malformed JSON payload."}), 400

    email_text = None
    if "email_text" in payload:
        email_text = payload["email_text"]
    elif "text" in payload:
        email_text = payload["text"]
    elif "email" in payload:
        email_text = payload["email"]
    elif "subject" in payload or "body" in payload:
        subj = payload.get("subject", "")
        body = payload.get("body", "")
        if not isinstance(subj, str) or not isinstance(body, str):
            return jsonify({"module": "email", "error": "'subject' and 'body' must be strings."}), 400
        email_text = f"{subj} {body}".strip()
    else:
        return jsonify(
            {
                "module": "email",
                "error": "Missing required field ('email_text', 'text', 'email', or 'subject'/'body').",
            }
        ), 400

    try:
        result = predict_email(email_text)
        return jsonify(result), 200
    except (ValueError, TypeError) as exc:
        return jsonify({"module": "email", "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"module": "email", "error": f"Internal prediction error: {exc}"}), 500


def create_app() -> Flask:
    """Create a standalone Flask app with the email detection blueprint registered."""
    app = Flask(__name__)
    app.register_blueprint(email_bp)
    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=5003, debug=False)
