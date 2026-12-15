# ThreatFusion AI — Chrome Browser Protection Extension (Manifest V3)

An independent Manifest V3 Chrome extension that connects browser navigation, link clicks, and Gmail inspection to the **ThreatFusion AI** Flask backend and trained ML models.

---

## 1. Installation (Chrome Developer Mode)

1. Start the ThreatFusion AI unified backend:
   ```bash
   python app.py
   ```
   Verify `GET http://127.0.0.1:5000/api/health` returns `"status": "healthy"`.
2. Open Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the `chrome_extension/` directory.
5. Copy the generated **Extension ID** from `chrome://extensions/` and set `THREATFUSION_EXTENSION_IDS=<your-extension-id>` when running the backend so CORS is restricted to your extension ID only (arbitrary `chrome-extension://*` origins are blocked).
6. Pin **ThreatFusion AI — Browser Protection** to the Chrome toolbar.

---

## 2. Configuration, Authentication & Privacy Controls

Open the **Extension Dashboard** from the popup (**Open Dashboard**) to configure:
- **Backend API URL**: Defaults to `http://127.0.0.1:5000` (use HTTPS for remote deployments).
- **No Shared Secrets in Extension**: Shared backend API keys are intentionally not stored in `chrome.storage.local` or extension JavaScript. For distributed deployments, use per-user OAuth2/OIDC or short-lived user-scoped session tokens rather than embedding a shared secret in client extension code.
- **URL Scanning & Blocking**: Toggle automatic URL scanning and pre-navigation blocking (`declarativeNetRequest` + warning interstitial, capped at 50 dynamic rules).
- **Email Content Scanning Consent (Opt-In)**: Disabled by default. Enable explicitly to allow Gmail subject/body inspection via `POST /api/email/scan`. Raw email bodies are **never** stored persistently. (Outlook Web is not yet implemented.)
- **Browser Telemetry**: Sends navigation metadata (`url`, `domain`, `category`, `action`) to `POST /api/extension/telemetry` for SOC correlation, kept strictly separate from CIC-IDS2017 network-flow XGBoost telemetry.
- **Theme**: Light mode by default; Dark mode supported across Popup, Warning Page, and Dashboard.

---

## 3. Permissions Explained

- `storage`: Stores user settings, privacy toggles, and TTL-expiring, model-version-aware URL cache entries.
- `tabs`: Reads active tab URL/ID for badge updates and warning-page redirects.
- `webNavigation`: Observes `onBeforeNavigate` events to trigger asynchronous URL scans.
- `declarativeNetRequest`: Installs dynamic redirect rules for confirmed malicious URLs.
- `host_permissions` (`127.0.0.1:5000`, `localhost:5000`, `https://mail.google.com/*`): Communicates with the local ThreatFusion backend and attaches the Gmail adapter.
- `optional_host_permissions` (`*://*/*`): Requested only when broader host inspection is granted by the user.

---

## 4. Architecture & API Integration

- **URL Scanning**: `POST /api/url/scan` (`url_v2_lr`) + `POST /api/explain/url`
- **Email Phishing Scanning**: `POST /api/email/scan` (`email_tfidf_lr_v1`) + `POST /api/explain/email`
- **Browser Telemetry**: `POST /api/extension/telemetry` (normalized as `browser_telemetry`, correlated in SQLite incidents, never fed into CIC-IDS2017 XGBoost)
- **False Positive Reporting**: `POST /api/extension/false-positive`
- **SOC Incident Summaries**: `GET /api/intelligence/incidents`, `GET /api/intelligence/overview`

---

## 5. Known Technical Limitations (Chrome Manifest V3)

1. **Asynchronous Navigation Inspection**: MV3 replaces synchronous Manifest V2 `webRequestBlocking` with asynchronous `webNavigation` and `declarativeNetRequest`. First-time typed URLs or fast redirects may begin loading before the async Flask ML response returns; subsequent navigations to confirmed threats are blocked immediately by dynamic DNR rules.
2. **Unsupported Pages**: Browser-internal pages (`chrome://`, `chrome-extension://`, `edge://`, `about:`, `file://`) cannot be scanned or injected by content scripts.
3. **Network Visibility**: A Chrome extension cannot capture device-wide raw packets or OS-level network flows. Browser telemetry is limited to browser-level HTTP/HTTPS destinations and does not replace a host/network sensor for the CIC-IDS2017 XGBoost NIDS model.
4. **Backend Unavailable State**: When the Flask backend is offline, the extension marks pages as `NOT_SCANNED` (`?` badge) and never claims an unscanned site is safe.
5. **Gmail DOM Changes**: Gmail selectors are isolated in `content/gmail_adapter.js` for resilience and future Outlook Web parity.

---

## 6. Testing Checklist

1. Load the unpacked extension in `chrome://extensions/` and verify the popup shows `Backend: healthy`.
2. Visit a benign website (e.g. `https://github.com/scikit-learn/scikit-learn`) and verify the popup shows `BENIGN` and the cache avoids duplicate API calls within TTL.
3. Test controlled malicious URL detection via a local HTML page with a harmless synthetic `<a href="http://192.168.1.20/paypal-login-verify/account.php">` link; verify click interception redirects to `warning/warning.html` and installs a dynamic DNR rule.
4. Stop the backend and verify the popup/badge reports `NOT_SCANNED` (`?`).
5. Enable **Email Content Scanning Consent**, open a Gmail message, and verify the ThreatFusion banner and link highlighting appear without storing raw email bodies.
6. Toggle Light/Dark themes in Popup and Dashboard.
