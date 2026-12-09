"""Root entry point for the ThreatFusion AI Unified Flask Backend."""

from integration.unified_api import create_unified_app

app = create_unified_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
