# ThreatFusion AI – Malicious URL Detection V2 Integration Readiness Report

## 1. Model Identity & Version
- **Experiment**: `Exp_C_NoWwwRegularized37`
- **Algorithm**: `Logistic Regression` (`Pipeline`: `SimpleImputer(strategy="median")` → `StandardScaler()` → `LogisticRegression(C=0.25, class_weight="balanced")`)
- **Model Version**: `url_v2_lr`
- **Feature Count**: `37` offline lexical features (excludes `has_www` from V1's 38 features)
- **Consistency Status**: Verified identical across `models/v2/model_config_v2.json`, `models/v2/evaluation_metrics_v2.json`, `evaluation/reports/v2/final_evaluation_v2.json`, `src/predict.py`, and `src/api.py`. V1 artifacts under `models/` remain completely untouched.

---

## 2. Fresh-Process Artifact Validation
- Loaded `best_url_model_v2.pkl`, `url_feature_extractor_v2.pkl`, `selected_features_v2.pkl`, `label_mapping_v2.pkl`, and `model_config_v2.json` in a fresh Python process via `load_artifacts(force_reload=True)`.
- Verified `len(selected_features_v2) == 37`, exact feature-order match with `URLFeatureExtractor.feature_names`, and zero reliance on training-session state.

---

## 3. Offline Inference Test Predictions (6 Required Cases)

| Test Case | URL | Expected | Predicted | Risk Score (0–100) | Confidence (Uncalibrated) | Model Version |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| GitHub non-`www` HTTPS | `https://github.com/scikit-learn/scikit-learn` | `BENIGN` | `BENIGN` | `16.62` | `0.8338` | `url_v2_lr` |
| Python Docs non-`www` HTTPS | `https://docs.python.org/3/` | `BENIGN` | `BENIGN` | `31.28` | `0.6872` | `url_v2_lr` |
| Held-out Benign non-`www` deep path | `https://muse.jhu.edu/journals/theatre_topics/` | `BENIGN` | `BENIGN` | `0.53` | `0.9947` | `url_v2_lr` |
| Held-out Benign with query | `https://www.arashian.com/index.php?topic=3803.0` | `BENIGN` | `BENIGN` | `3.81` | `0.9619` | `url_v2_lr` |
| Held-out HTTPS Phishing | `https://sercure-pagealert.cf/?checkpoint=facebook.com/standart` | `PHISHING` | `PHISHING` | `99.94` | `0.9994` | `url_v2_lr` |
| Held-out non-HTTPS Phishing | `http://acornpresscanada.com/x487kjfdsd9274r98yuofiwo5uodjld2/chase-home/verification-card.php?https://chaseonline.chase.com/Logon.aspx?LOB=RBGLogon` | `PHISHING` | `PHISHING` | `100.00` | `1.0000` | `url_v2_lr` |

*Note: `risk_score` and `confidence` are derived from uncalibrated classifier scores and must not be interpreted as calibrated real-world probabilities of compromise.*

---

## 4. Flask API Contract Verification
- **`GET /api/url/health`**: HTTP `200`, returns `{"module": "url", "status": "healthy", "best_model": "Logistic Regression", "model_version": "url_v2_lr", "n_features": 37}`.
- **`POST /api/url/scan`**:
  - Valid URLs return HTTP `200` with exact shared schema keys: `module`, `prediction`, `risk_score`, `confidence`, `reasons`, `model_version` (`"url_v2_lr"`).
  - Empty/invalid inputs return HTTP `400` with `{"module": "url", "error": "..."}`.

---

## 5. Known Limitations
1. **Recall Trade-off vs. V1**: Overall test phishing recall is `0.9081` (vs. `0.9883` in V1) and HTTPS phishing recall is `0.6873` (vs. `0.9602` in V1) due to removing the `has_www` collection shortcut without adding new diverse non-`www` benign and HTTPS phishing training data.
2. **Cross-Dataset Shift**: Models trained on PhiUSIIL alone still exhibit poor generalization to Mendeley (`Macro-F1 = 0.3107`), reflecting underlying dataset collection differences.
3. **Uncalibrated Probabilities**: `confidence` and `risk_score` are uncalibrated model scores, not calibrated compromise probabilities.
4. **Offline-Only Scope**: No live DNS, WHOIS, TLS certificate, or page-content verification is performed.

---

## 6. Integration Verdict
- **Academic Prototype Integration**: **YES — READY**. V2 (`url_v2_lr`) resolves V1's severe false-positive issue on modern non-`www` HTTPS URLs (`NonWwwHTTPS` specificity `0.8390` vs `0.0932`), passes all API contract and fresh-process tests, and conforms to the shared ThreatFusion AI JSON schema.
- **Production Readiness**: **NOT PRODUCTION-READY** based solely on offline benchmarks; production deployment would require expanding training data with verified non-`www` HTTPS benign URLs and modern HTTPS phishing URLs, plus probability calibration.
