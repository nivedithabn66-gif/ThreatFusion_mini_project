# ThreatFusion AI – Pre-Integration API Inspection Audit

**Mode:** Inspection-Only (no existing module files, models, or datasets modified).

---

## 1. Module Inventory

| Module | Blueprint | Routes | Model Version | Prediction Function |
| :--- | :--- | :--- | :--- | :--- |
| `email_phishing_detection` | `email_bp` (`email_detection`) | `GET /api/email/health`, `POST /api/email/scan` | `email_tfidf_lr_v1` | `predict_email(email_text)` |
| `malicious_url_detection` | `url_bp` (`url_detection`) | `GET /api/url/health`, `POST /api/url/scan` | `url_v2_lr` | `predict_url(url)` |
| `network_intrusion_detection` | `network_bp` (`network_nids`) | `GET /api/network/health`, `POST /api/network/scan` | `network_xgb_v1` (with `network_rf_v1`, `network_mc_v1`) | `predict(input_data)` |

---

## 2. Route & Dependency Conflict Analysis
1. **Route Collisions:** None. All three Blueprints use distinct `/api/email/*`, `/api/url/*`, and `/api/network/*` prefixes.
2. **Dependency Conflicts:** None. All three modules share compatible versions of `flask`, `numpy`, `pandas`, `scikit-learn`, `xgboost`, and `joblib`.
3. **CRITICAL — Python Package Namespace Collision (`src` and `preprocessing`):**
   - All three modules define top-level `src/` packages (`src/api.py`, `src/predict.py`).
   - Both `malicious_url_detection` and `network_intrusion_detection` define top-level `preprocessing/` packages.
   - Naive `sys.path` appending in a single Flask process would cause `sys.modules['src']` and `sys.modules['preprocessing']` collisions, and could break lazy `joblib.load()` unpickling of `URLFeatureExtractor` (`preprocessing.feature_engineering`).
   - **Resolution Plan (Phase 2):** Implement an isolated module loader in `integration/unified_api.py` that loads each module's `src.api` and eagerly warms its `load_artifacts()` cache inside an isolated `sys.path` / `sys.modules` context, without modifying any module source files.

---

## 3. Response Contract Differences
- `email_phishing_detection` and `malicious_url_detection` already emit the exact 6-key ThreatFusion contract (`module`, `prediction`, `risk_score`, `confidence`, `reasons`, `model_version`) for single-item scans.
- `network_intrusion_detection` emits the 6 core keys plus extra NIDS fields (`attack_type`, `attack_probability`, `risk_category` for single flows; `total_flows`, `benign_count`, `attack_count`, `mean_risk_score`, `results` for CSV/batch scans; and `reasons` is absent at the top level of batch summaries).
- **Resolution Plan (Phase 3):** Implement `integration/response_formatter.py` to ensure every `/api/*/scan` response guarantees the 6 standard ThreatFusion fields (`module`, `prediction`, `risk_score`, `confidence`, `reasons`, `model_version`) with consistent types.
