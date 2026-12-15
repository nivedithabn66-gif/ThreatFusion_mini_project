# ThreatFusion AI — Frontend Web Application

Modern React + Vite cybersecurity dashboard integrated with the ThreatFusion AI unified Flask backend (`app.py`).

## Development Startup

1. Start the unified Flask backend from the project root:
   ```bash
   python app.py
   ```
   *(Runs on `http://127.0.0.1:5000`.)*

2. Start the React + Vite frontend:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   *(Vite proxies `/api/*` to `http://127.0.0.1:5000` in development.)*

## Production Build & Deployment

1. Copy `.env.example` to `.env.production` (do not commit secrets) and set `VITE_API_BASE_URL`:
   ```env
   VITE_API_BASE_URL=https://your-flask-backend.example.com
   ```
2. Build the static bundle:
   ```bash
   npm run build
   ```
3. **Hosting Notes**:
   - **Same-origin Reverse Proxy (Recommended):** Serve `frontend/dist/` via Nginx/Caddy and proxy `/api/*` to Gunicorn/Waitress running `app:app`. Leave `VITE_API_BASE_URL` empty.
   - **Cross-origin Static Hosting (Vercel/Netlify):** Deploy `frontend/dist/` (SPA fallback configured in `vercel.json`) and enable `flask-cors` on the Flask backend for your frontend origin.
