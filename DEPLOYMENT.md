# ThreatFusion AI — Deployment & Operations Guide

## 1. Environment Configuration
1. Copy `.env.example` to `.env` (never commit `.env` with real secrets):
   - `THREATFUSION_API_KEY`: Optional shared secret for `/api/*` endpoints (except `/api/health` and `/api/*/health`). Leave blank for local/hackathon demo mode.
   - `THREATFUSION_CORS_ORIGINS`: Comma-separated allowed origins (defaults to localhost dev/backend ports).
   - `THREATFUSION_RATE_LIMIT_PER_MIN`: Sliding-window per-IP request cap (default `180`).
   - `THREATFUSION_DB_PATH`: SQLite path (defaults to `integration/data/threatfusion.db`).
   - `THREATFUSION_LLM_API_KEY` / `OPENAI_API_KEY`: Optional external LLM key for AI Copilot; if unset, Copilot uses local grounded fallback mode.

## 2. Database Initialization & Persistence
SQLite tables and indexes (`scan_events`, `indicators`, `incidents`, `analyst_feedback`, `tested_samples`) are automatically initialized on startup via `integration.storage.db.init_db()`.
To persist data across container/host restarts, mount or back up the `integration/data/` directory (or point `THREATFUSION_DB_PATH` to a persistent volume).

## 3. Frontend Production Build
```bash
cd frontend
npm install
npm run build
```
Outputs optimized, code-split static assets to `frontend/dist/`.

## 4. Backend Startup
```bash
python app.py
```
Runs the unified Flask + Flask-SocketIO server (`async_mode="threading"`) on `0.0.0.0:5000`.
For reverse-proxied production deployments (Nginx / Caddy), proxy `/api/*` and `/socket.io/*` (with WebSocket upgrade headers) to port `5000`, and serve `frontend/dist/` statically.

## 5. Health Checks
- Unified Health: `GET http://127.0.0.1:5000/api/health`
- Module Health: `GET /api/email/health`, `GET /api/url/health`, `GET /api/network/health`
- Expected status: `200 OK` with `"status": "healthy"` and all 3 modules `"available": true`.
