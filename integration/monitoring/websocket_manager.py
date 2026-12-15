"""Flask-SocketIO WebSocket manager for real-time SOC event broadcasting."""

from __future__ import annotations

import os
from typing import Any, Dict

from flask import Flask
from flask_socketio import SocketIO


def _cors_origins():
    raw = os.environ.get(
        "THREATFUSION_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5000,http://127.0.0.1:5000",
    )
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    return "*" if "*" in origins else origins


socketio = SocketIO(cors_allowed_origins=_cors_origins(), async_mode="threading")


def init_socketio(app: Flask) -> SocketIO:
    """Attach SocketIO to the unified Flask app."""
    socketio.init_app(app)
    return socketio


def broadcast_soc_event(event_name: str, payload: Dict[str, Any]) -> None:
    """Safely emit a real-time SOC event to connected dashboard clients."""
    try:
        socketio.emit(event_name, payload)
    except Exception:
        pass
