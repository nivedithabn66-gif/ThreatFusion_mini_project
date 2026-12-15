"""Security middleware for ThreatFusion AI: optional API-key auth, rate limiting, CORS, and security headers."""

from __future__ import annotations

import hmac
import os
import time
from collections import defaultdict, deque
from threading import Lock
from typing import Deque, Dict, List

from flask import Flask, Response, jsonify, request

_RATE_LOCK = Lock()
_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)


def get_allowed_cors_origins() -> List[str]:
    raw = os.environ.get(
        "THREATFUSION_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5000,http://127.0.0.1:5000",
    )
    return [o.strip() for o in raw.split(",") if o.strip()]


def register_security_controls(app: Flask) -> None:
    """Attach optional API-key auth, sliding-window rate limiting, CORS, and security headers."""

    @app.before_request
    def enforce_api_security():
        path = request.path or ""
        if not path.startswith("/api/"):
            return None

        if request.method == "OPTIONS":
            return Response(status=204)

        # Optional API-key authentication (enabled only when THREATFUSION_API_KEY is set)
        configured_key = os.environ.get("THREATFUSION_API_KEY", "").strip()
        is_health = path == "/api/health" or path.endswith("/health")
        if configured_key and not is_health:
            provided = request.headers.get("X-API-Key", "").strip()
            if not provided:
                auth_hdr = request.headers.get("Authorization", "")
                if auth_hdr.lower().startswith("bearer "):
                    provided = auth_hdr[7:].strip()
            if not provided or not hmac.compare_digest(provided, configured_key):
                return jsonify({"status": "error", "error": "Unauthorized: invalid or missing API key."}), 401

        # Sliding-window rate limiting (disabled during pytest TESTING mode)
        if not app.config.get("TESTING", False):
            limit = int(os.environ.get("THREATFUSION_RATE_LIMIT_PER_MIN", "180"))
            if limit > 0:
                client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local").split(",")[0].strip()
                now = time.monotonic()
                with _RATE_LOCK:
                    q = _RATE_BUCKETS[client_ip]
                    while q and now - q[0] > 60.0:
                        q.popleft()
                    if len(q) >= limit:
                        return jsonify({"status": "error", "error": "Rate limit exceeded. Try again shortly."}), 429
                    q.append(now)
        return None

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")

        origin = request.headers.get("Origin", "")
        allowed = get_allowed_cors_origins()
        allowed_ext_ids = {
            eid.strip()
            for eid in os.environ.get("THREATFUSION_EXTENSION_IDS", "").split(",")
            if eid.strip()
        }
        is_allowed_ext = origin in {f"chrome-extension://{eid}" for eid in allowed_ext_ids}
        if origin and (origin in allowed or "*" in allowed or is_allowed_ext):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-API-Key"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"

        if (request.path or "").startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
