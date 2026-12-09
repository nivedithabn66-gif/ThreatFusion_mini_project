# Email Phishing Detection – Dataset Inspection & Audit Report

**Dataset Inspected:** `email_phishing_detection/datasets/raw/meajor_cleaned_preprocessed.csv`  
**Audit Mode:** Inspection-Only (raw CSV untouched; no preprocessing or model training performed).

---

## 1. Dataset Integrity
- **File Size:** `191,121,228` bytes (`182.27 MB`)
- **Encoding & Delimiter:** Valid UTF-8, comma-delimited (`,`)
- **Dimensions:** `108,685` rows × `20` columns
- **Malformed Records:** `1` malformed row (index `51258`) containing `<|EMAIL_SEPARATOR|>` and `NaN` in `source` and `label`.

---

## 2. Schema Inspection
- **Email Content Columns:** `subject` (`str`, `1,455` missing), `body` (`str`, `1` missing)
- **Target Label Column:** `label` (`float64`, `1` missing)
- **Source Column:** `source` (`str`, `1` missing)
- **Metadata & Precomputed Columns (16):** `sender`, `sender_domain`, `receiver`, `receiver_domain`, `date`, `content_types`, `urls`, `url_count`, `url_length_max`, `url_length_avg`, `url_subdom_max`, `url_subdom_avg`, `attachment_count`, `has_attachments`, `attachment_types`, `language`.
  - If used for text modeling, only `subject` and `body` are appropriate for `predict_email(email_text)` (sender/receiver hashes and `enron.com` domains leak dataset origin).

---

## 3. Label Verification (Critical Finding)
- **Unique Values:** `0.0` (`60,650`), `1.0` (`48,034`), `NaN` (`1`).
- **Actual Source & Meaning:** Every valid row originates from the **TREC 2005, 2006, and 2007 Spam Track corpora** (`trec5`, `trec6`, `trec7`):
  - `0.0` = **Ham (legitimate)**
  - `1.0` = **Spam** (unsolicited bulk commercial spam, e.g. `"authentic viagra"`, `"LOANS @ [FINANCIAL_INFO]"`, `"Generic [PRODUCT], branded quality@"`)
- **Spam vs. Phishing Check:**
  - Classic bulk-spam keywords (`viagra`, `cialis`, `pharmacy`, `rolex`, `casino`, etc.) appear in `9.68%` (`4,652`) of `label=1` emails.
  - Phishing-related keywords (`password`, `verify`, `account`, `bank`, `login`, `paypal`, etc.) appear in only `7.84%` (`3,766`) of `label=1` emails.
  - **Conclusion:** This file is a **spam-vs-ham** subset, **not** a phishing-vs-legitimate dataset.

---

## 4. Class Distribution
- **`0.0` (Ham / Legitimate):** `60,650` (`55.80%`)
- **`1.0` (Spam):** `48,034` (`44.20%`)
- **Source-Wise Breakdown:**
  - `trec5`: `29,929` (`0.0`) / `19,654` (`1.0`) — Total `49,583`
  - `trec6`: `11,208` (`0.0`) / `3,797` (`1.0`) — Total `15,005`
  - `trec7`: `19,513` (`0.0`) / `24,583` (`1.0`) — Total `44,096`
  - `MISSING`: `1` (`NaN`)

---

## 5. Data Quality
- **Missing Values:** `attachment_types` (`107,019`), `urls` (`44,633`), `receiver`/`receiver_domain` (`2,371`), `subject` (`1,455`), `sender`/`sender_domain` (`494`), `body`/`content_types`/`language`/`source`/`label` (`1` each).
- **Duplicates:** `13` exact duplicate rows, `39,089` duplicate non-empty subjects, `5,178` duplicate non-empty bodies, `3,758` duplicate `(subject, body)` pairs, `0` conflicting labels on identical `(subject, body)`.
- **Text Artifacts:** `1` empty body, `543` short bodies (`< 20` chars), `252` bodies with HTML tags, `0` UTF-8 replacement characters (`\ufffd`).
- **Pre-applied Masking Tokens:** Text already contains synthetic placeholders (`[ORGANIZATION]`, `[NAME]`, `[FINANCIAL_INFO]`, `[PRODUCT]`, `[ADDRESS]`, `<|SIMBOL|>`, `<|EMOJI|>`, `<|EMAIL_SEPARATOR|>`) that will **not** appear in raw user-submitted emails at inference time.

---

## 6. Leakage Analysis
- **Duplicate Leakage:** `3,758` duplicate `(subject, body)` pairs would leak across random train/test splits unless deduplicated/grouped first.
- **Metadata Leakage:** `sender_domain` strongly leaks label (`enron.com` accounts for `21,660` benign emails vs. `0` in top spam domains).
- **Recommended Split Strategy (for valid email datasets):** Deduplicate normalized `(subject, body)` and apply group-aware stratified splitting (`StratifiedGroupKFold` grouped by body/thread hash).

---

## 7. Dataset Suitability Verdict

**Verdict: `NOT SUITABLE`** (for ThreatFusion AI's **Phishing Email Detection** module).

**Evidence:**
1. **Label Mismatch:** `label=1` in `trec5/6/7` denotes **general bulk spam**, not phishing; training on this file would build a 2005–2007 spam filter rather than a phishing detector.
2. **Inference Distribution Mismatch:** The text is pre-masked with tokens like `[ORGANIZATION]`, `[NAME]`, and `<|SIMBOL|>` that do not exist in real emails submitted to `POST /api/email/scan`.

**Ready for Model Development:** **NO.** Please provide a genuine phishing-vs-legitimate email dataset (e.g., raw unmasked Nazario Phishing Corpus + Enron/legitimate ham, CEAS-08 phishing subset, or a verified phishing-labelled CSV) before proceeding to preprocessing and training.
