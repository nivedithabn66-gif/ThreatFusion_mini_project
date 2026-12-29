# ThreatFusion AI — Email Scanning Dashboard

Standalone, lightweight email security inspection and monitoring dashboard structured alongside `chrome_extension/`. It connects directly to the unified ThreatFusion Flask backend (`python app.py`) and reuses `email_tfidf_lr_v1`, Explainable AI, and SOC email telemetry without duplicating ML models or storing raw email bodies.

## Structure
- `index.html` — Dashboard UI (KPI cards, Pre-Open/Deep Email Scanner, XAI panel, Recent Email Security Activity)
- `styles.css` — Light/Dark theme styling
- `app.js` — Interactive controller & privacy-preserving local history
- `services/api_client.js` — Connects to `/api/health`, `/api/email/scan`, `/api/explain/email`, `/api/monitoring/email-summary`, `/api/extension/email-telemetry`
- `services/email_policy.js` — 7-category verdict mapping, sender/domain impersonation checks, and metadata sanitization
- `tests/email_dashboard.test.mjs` — Automated Node tests

## How to Run
1. Start the Flask backend from the project root:
   ```powershell
   python app.py
   ```
2. Serve `email_scanning_dashboard/` locally (or open in any static server):
   ```powershell
   python -m http.server 5500 --directory email_scanning_dashboard
   ```
   Then open `http://localhost:5500/`.
