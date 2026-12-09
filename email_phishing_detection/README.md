# ThreatFusion AI – Email Phishing Detection Module

## 1. Overview
Independent phishing email detection module for **THREATFUSION AI**, providing text preprocessing, TF-IDF vectorization, binary classification (`PHISHING` vs. `LEGITIMATE`), grounded explanation reasons, and a Flask Blueprint (`GET /api/email/health`, `POST /api/email/scan`) conforming to the shared ThreatFusion JSON response contract.

## 2. Datasets & Label Semantics
- **Phishing (`1`):** `datasets/raw/Nazario.csv` (`1,565` raw → `1,563` valid after excluding `2` `"FOLDER INTERNAL DATA"` mbox artifacts).
- **Legitimate (`0`):** `datasets/raw/Enron.csv` (`15,791` `label=0` rows; `13,976` `label=1` spam rows explicitly excluded so spam is not conflated with phishing).
- **Processed Dataset:** `datasets/processed/email_dataset.csv` (`17,024` deduplicated rows: `15,474` LEGITIMATE, `1,550` PHISHING).
- *(Archived/Excluded: `meajor_cleaned_preprocessed.csv`, audited as `NOT SUITABLE` due to TREC spam-vs-ham labels and synthetic PII placeholders.)*

## 3. Model & Evaluation Results
- **Selected Model:** `Logistic Regression` (`email_tfidf_lr_v1`, `TfidfVectorizer(ngram_range=(1,1), sublinear_tf=True, max_features=30000)`, `C=2.0`, `class_weight="balanced"`).
- **Held-Out Test Set (`2,554` emails):** Accuracy `0.9977`, Precision `0.9871`, Recall `0.9871`, Macro-F1 `0.9929`, ROC-AUC `0.9999`, PR-AUC `0.9989`, FPR `0.0013`, FNR `0.0129`.

## 4. Usage
```python
from email_phishing_detection.src.predict import predict_email

result = predict_email("Subject: Verify account\nClick https://login-verify.tk to confirm password.")
```
Run Flask API: `python email_phishing_detection/src/api.py` (port `5003`)  
Run Tests: `python -m pytest email_phishing_detection/tests -v`

## 5. Known Limitations
- **Source Confounding:** All phishing emails come from Nazario and all legitimate emails come from Enron (`1999–2002`); `bias_audit.json` documents corpus-specific token memorization (`jose`, `monkey` vs. `enron`, `2001`, `ect`).
- **Uncalibrated Scores:** `risk_score` (`0–100`) and `confidence` (`0–1`) are uncalibrated classifier scores.
- **Prototype Scope:** Suitable for academic prototype integration; **not production-ready** without multi-source modern email corpora.
