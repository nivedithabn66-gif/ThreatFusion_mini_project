"""Flask Blueprint exposing Explainable AI endpoints (/api/explain/*)."""

from __future__ import annotations

from typing import Any, Callable, Dict

from flask import Blueprint, jsonify, request

from integration.explainability.email_explainer import explain_email_prediction
from integration.explainability.network_explainer import explain_network_prediction
from integration.explainability.url_explainer import explain_url_prediction

explain_bp = Blueprint("explainable_ai", __name__)

_ARTIFACT_GETTERS: Dict[str, Callable[[], Dict[str, Any]]] = {}


def register_artifact_getters(getters: Dict[str, Callable[[], Dict[str, Any]]]) -> None:
    _ARTIFACT_GETTERS.update(getters)


@explain_bp.route("/api/explain/email", methods=["POST"])
def explain_email():
    payload = request.get_json(silent=True) or {}
    text = payload.get("email_text") or payload.get("text") or f"{payload.get('subject', '')} {payload.get('body', '')}".strip()
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Provide non-empty email text or subject/body."}), 400
    getter = _ARTIFACT_GETTERS.get("email")
    if not getter:
        return jsonify({"error": "Email module unavailable."}), 503
    return jsonify(explain_email_prediction(text, getter())), 200


@explain_bp.route("/api/explain/url", methods=["POST"])
def explain_url():
    payload = request.get_json(silent=True) or {}
    url = payload.get("url", "")
    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "Provide non-empty 'url' string."}), 400
    getter = _ARTIFACT_GETTERS.get("url")
    if not getter:
        return jsonify({"error": "URL module unavailable."}), 503
    return jsonify(explain_url_prediction(url, getter())), 200


@explain_bp.route("/api/explain/network", methods=["POST"])
def explain_network():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload:
        return jsonify({"error": "Provide network flow JSON feature dictionary."}), 400
    getter = _ARTIFACT_GETTERS.get("network")
    if not getter:
        return jsonify({"error": "Network module unavailable."}), 503
    return jsonify(explain_network_prediction(payload, getter())), 200
