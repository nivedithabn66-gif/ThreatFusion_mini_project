# ThreatFusion AI – Email Phishing Detection Training & Testing Audit

**Overall Status:** `COMPLETED` (Academic Prototype Ready; **Not Production-Ready**)

---

## 1. Dataset Composition & Preprocessing
- **Sources (Zenodo Record `8339691`, MD5-verified):**
  - `Nazario.csv`: `1,565` raw rows → `2` `"FOLDER INTERNAL DATA"` mbox artifacts excluded → **`1,563` PHISHING (`1`)** rows.
  - `Enron.csv`: `29,767` raw rows → `13,976` `label = 1` spam rows excluded → **`15,791` LEGITIMATE (`0`)** rows.
  - **Combined before deduplication:** `17,354` rows.
  - **Exact normalized text duplicates removed:** `330` rows (`0` empty rows).
  - **Final Cleaned Dataset (`datasets/processed/email_dataset.csv`):** **`17,024` rows** (`15,474` LEGITIMATE [`90.90%`], `1,550` PHISHING [`9.10%`]).
- **Preprocessing Decisions:** Combined `subject` + `body` into `text`, stripped HTML tags (`html.unescape` + regex) while keeping URLs and phishing keywords, normalized Enron-style spaced punctuation, excluded `sender`/`receiver`/`date`/`urls` metadata, and retained `source` only for auditing.

---

## 2. Split Methodology & Leakage Checks
- **Method:** Group-aware stratified split (`split_group_aware`, `random_state=42`) grouped by normalized text hash (`group_key`).
- **Split Sizes:** Train `11,920` (`9.11%` phishing) | Validation `2,550` (`9.10%` phishing) | Test `2,554` (`9.08%` phishing).
- **Leakage Verification:** `0` `group_key` overlap and `0` `text` overlap across all pairs (`train–val`, `train–test`, `val–test`). TF-IDF was fit exclusively on `X_train`.

---

## 3. Source Bias Analysis (`bias_audit.json`)
- **Single-Source Confounding:** All `PHISHING (1)` records originate from `Nazario.csv` and all `LEGITIMATE (0)` records originate from `Enron.csv` (`1999–2002`).
- **Observed Vocabulary Memorization:** Top positive TF-IDF coefficients include phishing cues (`account`: `+8.77`, `payment`: `+4.78`, `click`: `+4.53`, `security`: `+2.93`) **as well as** Nazario-specific tokens (`jose`: `+5.90`, `monkey`: `+5.64`, `2022`: `+3.56`, `2016`: `+3.28`). Top negative coefficients include Enron-specific tokens (`enron`: `-5.06`, `2001`: `-3.05`, `vince`: `-2.60`, `ect`: `-1.78`).
- **Conclusion:** Independent cross-source generalization **cannot** be established from these two single-class sources alone.

---

## 4. Model Comparison & Final Test Results

| Model | Best Hyperparams (Val) | Val Macro-F1 | Val PR-AUC | Val Recall | Test Acc | Test Prec | Test Recall | Test Macro-F1 | Test Weighted-F1 | Test ROC-AUC | Test PR-AUC | Test FPR | Test FNR |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression (Selected)** | `ngram=(1,1)`, `C=2.0`, `balanced` | **`0.9917`** | **`0.9987`** | **`0.9871`** | `0.9977` | `0.9871` | `0.9871` | **`0.9929`** | `0.9977` | `0.9999` | `0.9989` | `0.0013` | `0.0129` |
| Multinomial Naive Bayes | `ngram=(1,2)`, `alpha=0.5` | `0.9847` | `0.9953` | `0.9784` | `0.9961` | `0.9826` | `0.9741` | `0.9881` | `0.9961` | `0.9996` | `0.9967` | `0.0017` | `0.0259` |

- **Selected Model:** `Logistic Regression` (`email_tfidf_lr_v1`), chosen strictly on validation `Macro-F1` (`0.9917`), `PR-AUC` (`0.9987`), and phishing `Recall` (`0.9871`).
- **Test Confusion Matrix (`2,554` emails):** `TN = 2,319`, `FP = 3` (`FPR = 0.0013`), `FN = 3` (`FNR = 0.0129`), `TP = 229`.

---

## 5. API Validation & Automated Testing
- **Endpoints (`src/api.py`):** `GET /api/email/health` and `POST /api/email/scan` verified with the ThreatFusion shared JSON contract (`module: "email"`, `prediction`, `risk_score`, `confidence`, `reasons`, `model_version: "email_tfidf_lr_v1"`). Raw email content is never logged.
- **Automated Tests:** `python -m pytest email_phishing_detection/tests -v` → **`8 passed, 0 failed, 0 skipped in 19.72s`**.

---

## 6. Limitations & Verdict
1. Single-source confounding (`Nazario` vs. `Enron`) inflates held-out split metrics; real-world non-Enron legitimate emails may carry higher false positives or miss modern phishing styles.
2. `risk_score` and `confidence` are uncalibrated classifier scores.
3. **Final Status:** **`COMPLETED`** for ThreatFusion AI academic prototype integration; **not production-ready** without multi-source modern legitimate and phishing corpora.
