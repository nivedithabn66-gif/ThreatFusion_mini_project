# ThreatFusion AI – Malicious URL Detection (V1 & V2) Complete Training & Testing Audit

**Audit Type:** Inspection-Only (no source code, models, datasets, or existing reports were modified).

---

## 1. Component Status Summary

| Component | Status | Evidence |
| :--- | :---: | :--- |
| Dataset preprocessing | **COMPLETED** | `dataset_inspection.json`, `preprocessing_summary.json`, `datasets/processed/combined_clean.csv` (`683,074` unique URLs) |
| Train/validation/test split | **COMPLETED** | `audit/split_audit.json` (`478,768` / `93,447` / `110,859`; `0` domain & URL overlap across all pairs) |
| Logistic Regression training | **COMPLETED** | `evaluation_metrics.json` (V1), `models/v2/evaluation_metrics_v2.json` (V2: `url_v2_lr`) |
| Random Forest training | **COMPLETED** | `evaluation_metrics.json` (V1), `models/v2/evaluation_metrics_v2.json` (V2) |
| XGBoost training | **COMPLETED** | `models/best_url_model.pkl` (V1: `url_xgb_v1`), `models/v2/evaluation_metrics_v2.json` (V2) |
| V1 evaluation | **COMPLETED** | `evaluation/reports/final_evaluation.json`, `model_comparison.csv`, ROC/PR/CM/FI plots |
| V2 evaluation | **COMPLETED** | `evaluation/reports/v2/final_evaluation_v2.json`, `model_comparison_v2.csv`, plots |
| Generalization audit | **COMPLETED** | `evaluation/reports/audit/cross_dataset_experiments.json`, `cross_dataset_comparison.csv` |
| Feature-bias audit | **COMPLETED** | `evaluation/reports/audit/feature_bias_audit.json` (`is_https` & `has_www` ablation) |
| Model artifact validation | **COMPLETED** | Fresh-process load of V1 (`XGBClassifier`, `url_xgb_v1`, 38 feats) & V2 (`LogisticRegression`, `url_v2_lr`, 37 feats) |
| Fresh-process inference | **COMPLETED** | `predict_url()` verified in fresh Python process for both V1 and V2 |
| Flask API testing | **COMPLETED** | `GET /api/url/health` and `POST /api/url/scan` verified serving `url_v2_lr` |
| Automated pytest | **COMPLETED** | `python -m pytest malicious_url_detection/tests -v`: **7 passed, 0 failed, 0 skipped in 22.62s** |

---

## 2. Dataset & Splitting Verification (Phases 1–2)
- **Original Raw Sources (Preserved)**:
  - Mendeley (`URL dataset.csv`): `450,176` rows, `2` cols (`url`, `type`), `0` missing; `legitimate` → `0`, `phishing` → `1`; `449,888` after deduplication.
  - PhiUSIIL (`PhiUSIIL_Phishing_URL_Dataset.csv`): `235,795` rows, `56` cols (`URL`, `label`, +54 precomputed), `0` missing; verified `1` → `0 (BENIGN)` and `0` → `1 (PHISHING)`; `234,897` after internal deduplication.
- **Combined Processed Dataset**: `683,074` unique URLs (`478,801` BENIGN [`70.10%`], `204,273` PHISHING [`29.90%`]; `1,711` cross-dataset duplicates removed; `0` conflicting labels).
- **Domain-Grouped Split (`random_state=42`)**:
  - Train: `478,768` (`70.09%`) | Validation: `93,447` (`13.68%`) | Test: `110,859` (`16.23%`).
  - Verified **0 domain overlap** and **0 exact URL overlap** across `train–val`, `train–test`, and `val–test`.
  - All `SimpleImputer` / `StandardScaler` transformers reside inside scikit-learn `Pipeline`s fit strictly on training data.

---

## 3. Model Training & Held-Out Test Comparison (Phases 3–5)

### V1 (`38` offline lexical features — `best_url_model.pkl` = `XGBoost` [`url_xgb_v1`])
| Model | Val Macro-F1 | Test Acc | Test Prec | Test Rec | Test Macro-F1 | Weighted-F1 | ROC-AUC | PR-AUC | FPR | FNR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | `0.9948` | `0.9951` | `0.9944` | `0.9883` | `0.9940` | `0.9951` | `0.9972` | `0.9962` | `0.0022` | `0.0117` |
| Random Forest | `0.9951` | `0.9957` | `0.9956` | `0.9893` | `0.9947` | `0.9957` | `0.9980` | `0.9972` | `0.0018` | `0.0107` |
| **XGBoost (V1 Sel)** | **`0.9952`** | `0.9951` | `0.9945` | `0.9883` | `0.9940` | `0.9951` | `0.9984` | `0.9978` | `0.0022` | `0.0117` |

### V2 (`Exp_C_NoWwwRegularized37`, `37` features excluding `has_www` — `best_url_model_v2.pkl` = `Logistic Regression` [`url_v2_lr`])
| Metric | V1 (`XGBoost`, 38 feats) | V2 (`Logistic Regression`, 37 feats) |
| :--- | :---: | :---: |
| Test Accuracy / Macro-F1 | `0.9951` / `0.9940` | `0.9473` / `0.9354` |
| Test Precision / Recall | `0.9945` / `0.9883` | `0.9074` / `0.9081` |
| Test ROC-AUC / PR-AUC | `0.9984` / `0.9978` | `0.9767` / `0.9671` |
| Test FPR / FNR | `0.0022` / `0.0117` | `0.0370` / `0.0919` |
| **Non-`www` HTTPS Benign Specificity** | `0.0932` (`90.68%` FP) | **`0.8390`** (`+74.58` pp) |
| Deep-Path Benign Specificity | `0.9985` | `0.9678` |
| HTTPS Phishing Recall | `0.9602` | `0.6873` |

- **Why V2 was selected for prototype integration**: V1 relies `88.04%` on `is_https` + `has_www`, flagging `90.68%` of legitimate non-`www` HTTPS URLs (e.g., `https://github.com/scikit-learn/scikit-learn` → `PHISHING`, risk `99.65`). V2 (`url_v2_lr`) classifies it as `BENIGN` (`risk_score: 16.62`), making interactive academic prototype demos usable.

---

## 4. Artifact, Fresh-Process Inference, API & Pytest Verification (Phases 6–8)
- **Artifacts Verified**: Both `models/` (V1: `url_xgb_v1`) and `models/v2/` (V2: `url_v2_lr`) load cleanly in a fresh Python process.
- **API Verified**: `GET /api/url/health` returns `200` (`model_version: "url_v2_lr"`, `n_features: 37`); `POST /api/url/scan` returns the exact ThreatFusion contract (`module`, `prediction`, `risk_score`, `confidence`, `reasons`, `model_version: "url_v2_lr"`) and `400` on invalid/empty input.
- **Pytest**: `python -m pytest malicious_url_detection/tests -v` → **`7 passed, 0 failed, 0 skipped in 22.62s`**.

---

## 5. Missing Experiments, Risks & Final Verdict
1. **Uncalibrated Probabilities**: Neither V1 nor V2 applies Platt/isotonic calibration; `confidence` and `risk_score` are uncalibrated model scores.
2. **Dataset Diversity Gap**: No external non-`www` HTTPS benign or modern HTTPS phishing datasets were ingested yet (causing the `0.6873` HTTPS phishing recall trade-off in V2 and `PhiUSIIL→Mendeley` shift `Macro-F1 ~0.31–0.32`).
3. **Multi-Module Test Import Note**: Running `pytest` from the workspace root across both `network_intrusion_detection/` and `malicious_url_detection/` simultaneously causes a `sys.modules['preprocessing']` collision; each module's test suite must be invoked on its own directory.
4. **Final Verdict**: The Malicious URL Detection module is **fully trained, tested, and evaluated for academic prototype integration** (serving V2 `url_v2_lr`), and is **NOT production-ready** without additional diverse training data and probability calibration.
