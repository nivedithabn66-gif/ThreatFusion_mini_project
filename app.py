"""Root entry point for the ThreatFusion AI Unified Flask + SocketIO Backend."""

from dotenv import load_dotenv

load_dotenv(override=False)

from integration.monitoring.websocket_manager import socketio
from integration.unified_api import create_unified_app

app = create_unified_app()

if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=5000, debug=False, allow_unsafe_werkzeug=True)
