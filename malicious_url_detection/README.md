# ThreatFusion AI – Malicious URL Detection Module

## 1. Overview
This module implements the **Malicious URL Detection** component for **THREATFUSION AI – Integrated AI-Based Cybersecurity Threat Detection System**. It classifies URLs as `BENIGN` or `PHISHING` **entirely offline** using lexical features extracted from the submitted URL string—without visiting URLs, running browser automation, or making DNS/WHOIS/external API requests.

---

## 2. Dataset Sources & Inspection
Two labeled URL datasets were inspected and integrated without modifying the original files:
1. **Mendeley Phishing URL Dataset** (`URL dataset.csv`):
   - `450,176` rows, `2` columns (`url`, `type`)
   - `0` missing values
   - Raw labels: `legitimate` (`345,738`), `phishing` (`104,438`)
2. **UCI PhiUSIIL Phishing URL Dataset** (`PhiUSIIL_Phishing_URL_Dataset.csv`):
   - `235,795` rows, `56` columns (`URL`, `label`, plus 54 precomputed URL/HTML/page-content features)
   - `0` missing values
   - Raw labels: `1` (`134,850`), `0` (`100,945`)

---

## 3. Label Mapping
Inspection of actual PhiUSIIL rows confirmed that PhiUSIIL encodes **`1 = legitimate`** and **`0 = phishing`** (the inverse of standard binary phishing labels). Both datasets were explicitly standardized to:
- **`0 = BENIGN`**
- **`1 = PHISHING`**

| Dataset | Original Label | Standardized Label |
| :--- | :--- | :---: |
| Mendeley (`URL dataset.csv`) | `legitimate` | `0` (`BENIGN`) |
| Mendeley (`URL dataset.csv`) | `phishing` | `1` (`PHISHING`) |
| PhiUSIIL (`PhiUSIIL_Phishing_URL_Dataset.csv`) | `1` | `0` (`BENIGN`) |
| PhiUSIIL (`PhiUSIIL_Phishing_URL_Dataset.csv`) | `0` | `1` (`PHISHING`) |

No unknown or ambiguous classes were present (`0` rows excluded for unknown labels).

---

## 4. Preprocessing & Deduplication
Implemented in `preprocessing/data_loader.py` and `preprocessing/data_cleaning.py`:
- **Offline URL Normalization**: Stripped whitespace, lowercased scheme and netloc, handled malformed bracketed netlocs safely without network requests.
- **Mendeley Cleaned**: `449,888` rows (`288` normalized duplicates removed).
- **PhiUSIIL Cleaned**: `234,897` rows (`898` normalized duplicates removed).
- **Combined Deduplicated Dataset**: `683,074` unique URLs (`1,711` cross-dataset duplicates removed; `0` conflicting label URLs; `6,847` shared domains across datasets).
  - `BENIGN (0)`: `478,801` (`70.10%`)
  - `PHISHING (1)`: `204,273` (`29.90%`)
- **Domain-Grouped Splitting (70% / 15% / 15%)**:
  - Train: `478,768` rows (`29.71%` phishing)
  - Validation: `93,447` rows (`32.50%` phishing)
  - Test: `110,859` rows (`28.55%` phishing)
  - **Domain overlap**: `0` domains shared between train and test, `0` between train and validation.

---

## 5. Offline Lexical Feature Engineering
Implemented in `preprocessing/feature_engineering.py` via `extract_url_features(url)` and `URLFeatureExtractor`:
- **Excluded PhiUSIIL Live/Leakage Features**: Excluded HTML/page-crawling and reference-corpus features (`LineOfCode`, `HasTitle`, `NoOfiFrame`, `HasExternalFormSubmit`, `HasPasswordField`, `NoOfImage`, `NoOfCSS`, `NoOfJS`, `URLSimilarityIndex`, `TLDLegitimateProb`, `URLCharProb`, etc.) because they are unavailable when scanning an arbitrary offline URL.
- **Extracted 38 Offline Lexical Features**:
  - Lengths: `url_length`, `hostname_length`, `path_length`, `query_length`, `fragment_length`, `tld_length`, `max_token_length`
  - Character counts & ratios: `num_dots`, `num_subdomains`, `num_digits`, `num_letters`, `digit_ratio`, `letter_ratio`, `num_special_chars`, `special_char_ratio`, `num_hyphens`, `num_underscores`, `num_slashes`, `num_question_marks`, `num_equal_signs`, `num_ampersands`, `num_at_symbols`, `num_percent_signs`, `num_double_slashes`
  - Structural & lexical indicators: `is_https`, `has_www`, `has_ip_hostname`, `has_port`, `has_punycode`, `has_shortener`, `has_suspicious_tld`, `suspicious_keyword_count`, `sensitive_brand_count`
  - Complexity & ratios: `hostname_entropy`, `url_entropy`, `char_continuation_rate`, `path_to_url_ratio`, `hostname_to_url_ratio`

---

## 6. Model Comparison & Evaluation Results (Held-Out Test Set: 110,859 URLs)

| Model | Val Macro-F1 | Val Recall | Test Accuracy | Test Precision | Test Recall | Test Macro-F1 | Test ROC-AUC | Test PR-AUC | Test FPR | Test FNR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | 0.9948 | 0.9901 | 0.9951 | 0.9944 | 0.9883 | 0.9940 | 0.9972 | 0.9962 | 0.0022 | 0.0117 |
| Random Forest | 0.9951 | 0.9907 | 0.9957 | 0.9956 | 0.9893 | 0.9947 | 0.9980 | 0.9972 | 0.0018 | 0.0107 |
| **XGBoost (Selected)** | **0.9952** | **0.9921** | **0.9951** | **0.9945** | **0.9883** | **0.9940** | **0.9984** | **0.9978** | **0.0022** | **0.0117** |

*Model selection used **validation** `Macro-F1` and `Recall` (`XGBoost` selected on validation).*

### Per-Source Held-Out Test Performance (Best Model: XGBoost)
- **Mendeley test subset**: Accuracy `0.9965`, Precision `0.9898`, Recall `0.9940`, Macro-F1 `0.9949`, ROC-AUC `0.9994`
- **PhiUSIIL test subset**: Accuracy `0.9921`, Precision `0.9995`, Recall `0.9824`, Macro-F1 `0.9919`, ROC-AUC `0.9966`

### Cross-Dataset Shift Diagnostic (Train on One Source, Test on Other)
- `Mendeley -> PhiUSIIL`: Accuracy `0.9800`, Macro-F1 `0.9794`, ROC-AUC `0.9938`
- `PhiUSIIL -> Mendeley`: Accuracy `0.3343`, Recall `0.9991`, Precision `0.2581`, Macro-F1 `0.3231`, ROC-AUC `0.6176`

---

## 7. Usage

### Python Inference (`predict_url`)
```python
from malicious_url_detection.src.predict import predict_url

result = predict_url("https://www.wikipedia.org/wiki/Machine_learning")
```

### Flask API (`POST /api/url/scan`, `GET /api/url/health`)
```bash
python malicious_url_detection/src/api.py
```
```json
POST /api/url/scan
{ "url": "https://example.com" }
```

### Run Tests
```bash
python -m pytest malicious_url_detection/tests -v
```

---

## 8. Known Limitations
1. **Collection Shortcut Bias (`is_https` & `has_www`)**: In the combined datasets, `is_https` (`0.6755`) and `has_www` (`0.2049`) dominate feature importance because legitimate PhiUSIIL URLs almost uniformly begin with `https://www.`. Consequently, legitimate modern URLs without `www.` (e.g., `https://github.com/scikit-learn/scikit-learn`) can be falsely flagged as `PHISHING` (`risk_score: 99.65`).
2. **Cross-Dataset Domain Shift**: Training solely on PhiUSIIL generalizes poorly to Mendeley (`Macro-F1 = 0.3231`), confirming strong distributional differences between dataset collection pipelines.
3. **Uncalibrated Probabilities**: `risk_score` (`0–100`) and `confidence` (`0–1`) are derived from uncalibrated classifier `predict_proba` outputs (with `scale_pos_weight`) and should be treated as relative risk indicators rather than calibrated probabilities of compromise.
4. **Offline-Only Scope**: Because no DNS, WHOIS, or live page inspection is performed, newly registered lookalike domains without suspicious lexical tokens may evade lexical-only detection.
