# ThreatFusion AI — Complete Project Implementation & Plan Summary

**Repository:** `https://github.com/nivedithabn66-gif/ThreatFusion_mini_project.git`  
**Active Feature Branch:** `feature/scanning-improvements` (merged `feature/gmail-preopen-security`; `main` kept untouched)  
**Architecture:** Integrated AI-Based Cybersecurity Threat Detection System (ML Backend + Unified SOC + React Dashboard + Chrome MV3 Extension)

---

## 1. Machine Learning Detection Modules (Frozen Verified Models)

### A. Email Phishing Detection (`email_phishing_detection/`)
- **Model:** TF-IDF + Logistic Regression (`email_tfidf_lr_v1`, `ngram_range=[1, 1]`, `C=2.0`)
- **Dataset:** Nazario phishing + Enron legitimate (`0 = LEGITIMATE`, `1 = PHISHING`)
- **Held-Out Test Metrics (2,554 samples):**
  - Accuracy: `99.77%` (`0.9977`) | Precision: `0.9871` | Recall: `0.9871` | Macro F1: `0.9929` | ROC-AUC: `0.9999`
- **API:** `POST /api/email/scan`, `GET /api/email/health`

### B. Malicious URL Detection (`malicious_url_detection/`)
- **Model:** XGBoost / Logistic Regression (`url_xgb_v1` / `url_v3_lr`, 38 lexical & structural features)
- **Split:** Domain-grouped stratified split (zero domain overlap across train `478,768`, val `93,447`, test `110,859`)
- **Held-Out Test Metrics (110,859 samples):**
  - Accuracy: `99.51%` (`0.9951`) | Precision: `0.9945` | Recall: `0.9883` | Macro F1: `0.9940` | ROC-AUC: `0.9984`
- **API:** `POST /api/url/scan`, `GET /api/url/health`

### C. Network Intrusion Detection (`network_intrusion_detection/`)
- **Model:** XGBoost Binary & Multiclass (`network_xgb_v1`, `network_mc_v1`, 32 selected CIC-IDS2017 features)
- **Held-Out Binary Test Metrics (374,728 samples):**
  - Accuracy: `99.90%` (`0.9990`) | Precision: `0.9942` | Recall: `0.9998` | F1: `0.9970` | ROC-AUC: `1.0000`
- **API:** `POST /api/network/scan`, `GET /api/network/health`

---

## 2. Unified Flask Backend & SOC Intelligence (`app.py`, `integration/`)

- **Unified API (`integration/unified_api.py`):**
  - Health & Scan contracts: `/api/health`, `/api/email/scan`, `/api/url/scan`, `/api/network/scan`
  - Extension Console HTTP routes: `/extension-dashboard/dashboard/dashboard.html`, `/email-dashboard/dashboard.html`
- **Multi-Source URL Verification (`integration/verification/`):**
  - 6-state policy (`TRUSTED`, `SAFE`, `SUSPICIOUS`, `MALICIOUS`, `GOVERNMENT_RESTRICTED`, `UNVERIFIED`) in `decision_engine.py`
  - Google Safe Browsing API v5 (`urls:search`) integration (`intel_providers.py`)
  - Evidence-backed Government Restriction Registry (`government_restrictions` + `restriction_audit_log` tables)
- **Explainable AI (`integration/explainability/`):**
  - `/api/explain/url`, `/api/explain/email`, `/api/explain/network` using actual model features and coefficients
- **AI Security Copilot (`integration/copilot/`):**
  - `/api/copilot/chat` powered by `google-genai` (`GEMINI_API_KEY`, `GEMINI_MODEL`) with grounded SQLite context and safe fallback
- **Real-Time SOC & Storage (`integration/monitoring/`, `integration/storage/db.py`):**
  - SocketIO live telemetry stream (`websocket_manager.py`)
  - SQLite (`integration/data/threatfusion.db`) tables: `scan_events`, `indicators`, `incidents`, `tested_samples`, `analyst_feedback`, `false_positive_urls`, `user_blocked_urls`, `government_restrictions`, `restriction_audit_log`
- **Security Controls (`integration/security.py`):**
  - Optional API-key auth, CORS allowlisting (`THREATFUSION_CORS_ORIGINS`, `THREATFUSION_EXTENSION_IDS`), security headers, and sliding-window rate limiting (`THREATFUSION_RATE_LIMIT_PER_MIN=1200`)

---

## 3. React + Vite SOC Dashboard (`frontend/`)

- **Navigation & Shell (`frontend/src/components/Layout.jsx`):**
  - Top navigation: Dashboard, Detection (Universal, URL, Email, Network), Intelligence (Threat Intel, Threat Graph, AI Copilot, Live SOC, Scan History), Analytics, System (System Health, About)
  - Direct **Chrome Extension** button in the top-right header opening the live `chrome-extension://` Browser Protection Console (with HTTP fallback)
  - Light/Dark theme switcher and notifications
- **Interactive Modules:**
  - Universal auto-routing scanner, Explainable AI panels, Threat Relationship Graph, Live WebSocket SOC feed, and floating AI Security Copilot

---

## 4. Chrome Manifest V3 Extension (`chrome_extension/`) & Email Console (`email_scanning_dashboard/`)

- **Pre-Navigation URL Protection & DNR Blocking:**
  - `navigation_monitor.js`, `link_scanner.js`, `page_scanner.js`, `rule_manager.js`, `protection_manager.js`
  - High-risk threshold blocking (`> 75%` blocks preview as `NOT SAFE`), custom domain blocklist (`hitv.app`, `castleapp.com`, user-managed domains), and Chrome Declarative Net Request (`declarativeNetRequest`) rules
  - Full-webpage rescan (`TF_RESCAN_PAGE`) with transparent sweeping scanlines
- **User-Trained Feedback Loop (Database + Immediate Enforcement):**
  - **Report False Positive (`warning.html` / `warning.js`)**: Saves to `false_positive_urls` + `tested_samples`, clears cache/DNR block, opens the site immediately, and returns `SAFE` (`risk_score: 0.0`) on future visits
  - **Mark as Not Legitimate (`popup.html` / `popup.js`)**: Saves to `user_blocked_urls` + `tested_samples`, adds to `customBlockedDomains`, syncs DNR rules, and immediately blocks preview via `warning.html`
- **Two-Stage Gmail Email Protection (`gmail_adapter.js`, `email_scanner.js`, `email_analyzer.js`):**
  - **Stage 1 (Inbox Open):** Transparent blurred overlay (`#tf-stage1-overlay`) with horizontal scanlines while scanning visible inbox rows through a bounded queue (concurrency `= 2`), displaying `SCANNING`, `SAFE`, `SUSPICIOUS`, `MALICIOUS`, `UNVERIFIED`, or `CONSENT_DISABLED` badges
  - **Stage 2 (Email Click):** Solid opaque `#fef2f2` / `#ffffff` overlay (`#tf-stage2-overlay`, uniform with the URL warning theme) hiding email content until deep body & link verification completes:
    - `SAFE`: Auto-opens cleanly
    - `ADVERTISEMENT`: Classifies promotional/newsletter/job-alert emails as `ADVERTISEMENT` with **Move to Trash**, **Preview Anyway**, **Rescan Email**, and **Return to Inbox**
    - `MALICIOUS` / `PHISHING`: Blocks preview and offers **Move to Trash** (2-step confirmation), **Preview Anyway** (`[WARNING VIEW]` + guarded links), **Rescan Email**, and **Return to Inbox**
  - **Privacy:** Explicit opt-in via `emailScanningConsent`; raw email bodies are never stored in `chrome.storage.local` or SQLite

---

## 5. Verification Status & Remaining Roadmap

- **Verified Automated Suites:**
  - `email_phishing_detection/tests`: `8 passed`
  - `malicious_url_detection/tests`: `8 passed`
  - `network_intrusion_detection/tests`: `11 passed`
  - `integration/tests/test_extension_api.py` + `test_verification_engine.py`: `10 passed`
  - `chrome_extension/tests/extension_unit_test.mjs`: `ALL_GMAIL_PREOPEN_FIXTURE_TESTS_PASSED`, `ALL_EXTENSION_UNIT_TESTS_PASSED`
  - `frontend` production build (`npm run build`): `✓ built`
- **Next Planned Milestones on `feature/scanning-improvements`:**
  - Further URL/Email/Network threshold calibration & dataset expansion evaluation reports
  - Final branch review and merge approval into `main`
