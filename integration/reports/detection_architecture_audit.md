# ThreatFusion AI — Stage 1 Detection Architecture & Baseline Audit

**Branch:** `feature/scanning-improvements` (branched from `origin/main`)  
**Repository:** `https://github.com/nivedithabn66-gif/ThreatFusion_mini_project.git`  
**Workspace:** `C:\Users\Niveditha B N\OneDrive\Documents\Niveditha B N\Mini_project`

## 1. Existing Detection Modules & Verified Held-Out Metrics

### A. Email Phishing Detection (`email_phishing_detection/`)
- **Best Model:** Logistic Regression (`email_tfidf_lr_v1`, `ngram_range=[1, 1]`, `C=2.0`, `decision_threshold=0.5`)
- **Label Mapping:** `0 = LEGITIMATE`, `1 = PHISHING`
- **Artifacts:** `best_email_model.pkl`, `tfidf_vectorizer.pkl`, `feature_config.json`, `model_config.json`, `evaluation_metrics.json`, `training_metadata.json`
- **Held-Out Test Metrics (2,554 samples: 2,322 LEGITIMATE, 232 PHISHING):**
  - Accuracy: `0.9977` (`99.77%`)
  - Precision: `0.9871` | Recall: `0.9871` | F1: `0.9871` | Macro F1: `0.9929`
  - ROC-AUC: `0.9999` | PR-AUC: `0.9989` | FPR: `0.0013` | FNR: `0.0129`
  - Confusion Matrix: `[[2319, 3], [3, 229]]`

### B. Malicious URL Detection (`malicious_url_detection/`)
- **Best Model:** XGBoost (`url_xgb_v1`, 38 lexical/structural features, `decision_threshold=0.5`)
- **Split:** Domain-grouped stratified split (zero domain overlap across train `478,768`, val `93,447`, test `110,859`)
- **Artifacts:** `best_url_model.pkl`, `url_feature_extractor.pkl`, `selected_features.pkl`, `label_mapping.pkl`, `model_config.json`, `evaluation_metrics.json`
- **Held-Out Test Metrics (110,859 samples: 79,214 BENIGN, 31,645 PHISHING):**
  - Accuracy: `0.9951` (`99.51%`)
  - Precision: `0.9945` | Recall: `0.9883` | F1: `0.9914` | Macro F1: `0.9940`
  - ROC-AUC: `0.9984` | PR-AUC: `0.9978` | FPR: `0.0022` | FNR: `0.0117`
  - Confusion Matrix: `[[79041, 173], [369, 31276]]`

### C. Network Intrusion Detection (`network_intrusion_detection/`)
- **Best Binary & Multiclass Model:** XGBoost (`network_xgb_v1`, `network_mc_v1`, 32 selected CIC-IDS2017 features, `binary_decision_threshold=0.5`)
- **Split:** Train `1,748,729` | Val `374,728` | Test `374,728`
- **Artifacts:** `xgboost_model.pkl`, `random_forest_model.pkl`, `multiclass_model.pkl`, `preprocessing_pipeline.pkl`, `selected_features.pkl`, `label_mapping.pkl`, `model_config.pkl`, `evaluation_metrics.pkl`
- **Held-Out Binary Test Metrics (374,728 samples: 310,867 BENIGN, 63,861 ATTACK):**
  - Accuracy: `0.9990` (`99.90%`)
  - Precision: `0.9942` | Recall: `0.9998` | F1: `0.9970` | Macro F1: `0.9982`
  - ROC-AUC: `1.0000` (`0.999977`) | FPR: `0.0012` | FNR: `0.0002`
  - Confusion Matrix: `[[310495, 372], [11, 63850]]`

## 2. Baseline Pytest Verification (Per-Module Isolated Runs)

- `python -m pytest email_phishing_detection/tests -q`: `8 passed`
- `python -m pytest malicious_url_detection/tests -q`: `8 passed`
- `python -m pytest network_intrusion_detection/tests -q`: `11 passed`
- `python -m pytest integration/tests/test_unified_backend.py -q`: `4 passed, 3 skipped`

*(Note: Running all three module test suites inside a single pytest process triggers `src.config` / `preprocessing` package-name collisions because each module defines its own `src` and `preprocessing` top-level directories; running per module is clean and passes 100%.)*

## 3. Improvement Opportunities for Subsequent Stages

1. **URL Threshold Calibration & Evaluation**: Evaluate `url_v3_lr` / `url_xgb_v1` calibration and edge-case query-parameter handling (e.g. search engine URLs with long base64 query strings).
2. **Email Phishing Evaluation**: Benchmark false-positive/false-negative behavior on short subjects, promotional/newsletter emails, and obfuscated URLs.
3. **Network Intrusion Evaluation**: Verify threshold calibration and top attack-class recall on the CIC-IDS2017 held-out split.
4. **Unified Integration**: Ensure unified threat scoring, API contracts, frontend dashboard, and Chrome extension remain regression-free.
