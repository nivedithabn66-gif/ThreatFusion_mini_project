# ThreatFusion AI — Gmail Pre-Open Security Architecture Audit

**Branch:** `feature/gmail-preopen-security`  
**Workspace:** `c:\Users\Niveditha B N\OneDrive\Documents\Niveditha B N\Mini_project`  
**Remotes:**  
- `origin`: `https://github.com/nivedithabn66-gif/ThreatFusion_mini_project.git`  
- `upstream`: `https://github.com/meghana-manjunath75/ThreatFusion-AI.git`

## 1. Existing Architecture Inventory

| Component | Path | Current Status |
|---|---|---|
| Gmail DOM Adapter | `chrome_extension/content/gmail_adapter.js` | Implemented: row detection, Stage A metadata extraction, Stage B body/link extraction, `openInboxRow`, `moveRowToSpam`, `moveRowToTrash`, `moveOpenEmailToTrash`. |
| Gmail Pre-Open & Stage-2 Scanner | `chrome_extension/content/email_scanner.js` | Implemented: Stage-1 transparent inbox scanlines (`#tf-stage1-overlay`), bounded concurrency=2 queue, `pointerdown`/`mousedown`/`click`/`keydown` capture, Stage-2 solid `#020617` deep scan (`#tf-stage2-overlay`), `ADVERTISEMENT` / `MALICIOUS` / `UNVERIFIED` / `SAFE` handling, `Move to Trash`, `Move to Spam`, `Preview Anyway`, `Rescan Email`. |
| Email Analyzer | `chrome_extension/services/email_analyzer.js` | Implemented: ML integration (`/api/email/scan`), 4-state/6-state URL verification, sender brand checks (excluding third-party event/sponsorship contexts), `ADVERTISEMENT` detection, 7-category verdict derivation. |
| Background Protection & SW | `chrome_extension/background/protection_manager.js`, `service_worker.js` | Implemented: `evaluateEmailPayload`, email scan caching (`SCAN_UNAVAILABLE` excluded), email stats, SOC telemetry (`POST /api/extension/email-telemetry`). |
| Email ML API & Model | `email_phishing_detection/src/api.py` | Implemented: `email_tfidf_lr_v1` via `POST /api/email/scan` and `GET /api/email/health`. |
| SOC Storage & Monitoring | `integration/storage/db.py`, `integration/monitoring/websocket_manager.py`, `email_scanning_dashboard/` | Implemented: SQLite event/telemetry persistence, SocketIO live stream, standalone email scanning dashboard. |
| Popup & Extension Settings | `chrome_extension/popup/popup.html`, `popup.js`, `services/storage_service.js` | Implemented: `protectionEnabled`, `emailScanningConsent`, `autoInboxScanEnabled`, `preOpenProtectionEnabled`, `suspiciousEmailWarningsEnabled`, theme persistence. |

## 2. Baseline Test Results

- `node chrome_extension/tests/extension_unit_test.mjs`: `ALL_GMAIL_PREOPEN_FIXTURE_TESTS_PASSED`, `ALL_EXTENSION_UNIT_TESTS_PASSED`
- `python -m pytest integration/tests/test_extension_api.py email_phishing_detection/tests -v`: `12 passed`

## 3. Identified Enhancement Gaps on `feature/gmail-preopen-security`

1. **Stage A Row Statuses**: Show `SCANNING` indicator on inbox rows while an async scan is in flight, without breaking existing `data-tf-classification` assertions.
2. **Theme Synchronization**: Apply `cachedSettings.theme` (`light`/`dark`) explicitly to Gmail overlays/modals in addition to `prefers-color-scheme`.
3. **Settings Parity**: Verify `Email Scan Notifications` and `Automatic Spam Handling` toggles persist cleanly in `storage_service.js` and `popup.html` / `popup.js` without auto-deleting uncertain emails.
4. **Expanded Tests**: Add unit/fixture assertions for `ADVERTISEMENT` classification, Stage-2 `Move to Trash` / `Preview Anyway`, and privacy/settings persistence.
