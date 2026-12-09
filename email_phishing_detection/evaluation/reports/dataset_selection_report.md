# Email Phishing Detection – Replacement Dataset Selection Report

## 1. Status of Existing Dataset
- **File:** `email_phishing_detection/datasets/raw/meajor_cleaned_preprocessed.csv` (preserved untouched)
- **Audit Verdict:** `NOT SUITABLE` (see `dataset_audit.md` and `dataset_audit.json`).
- **Reason:** All valid rows (`108,684`) originate from TREC 2005–2007 Spam Track corpora (`trec5`, `trec6`, `trec7`), which label general bulk commercial spam as `1` rather than phishing, and inject synthetic PII placeholders (`[ORGANIZATION]`, `[NAME]`, `<|SIMBOL|>`) absent in real user-submitted emails.

---

## 2. Candidate Replacement Datasets Investigated

### A. Verified Phishing Datasets (`PHISHING = 1`)
1. **Nazario Phishing Corpus**
   - **Official Source:** `https://monkey.org/~jose/phishing/`
   - **License:** Creative Commons Attribution 4.0 International (**CC-BY-4.0**)
   - **Volume & Format:** ~`9,500–11,500+` real-world phishing emails distributed as `.mbox` / `.eml` files (`2015–2025+`).
   - **Fields:** Full RFC 822/MIME headers (`From`, `To`, `Date`, `Subject`), raw `Body` (plain/HTML), and embedded `URLs`.
   - **Masking:** None (unmasked raw phishing emails).
2. **Champa et al. Curated CSVs (`Nazario.csv`, `Nigerian_Fraud.csv`)**
   - **Official Source:** Zenodo / Figshare (*"Curated datasets and feature analysis for phishing email detection with machine learning"*, Champa, Rabbi, & Zibran, IEEE ICMI).
   - **Fields:** `sender`, `receiver`, `date`, `subject`, `body`, `urls`, `label`.
   - **Suitability:** `Nazario.csv` provides standardized, unmasked phishing emails directly usable in CSV form. `Nigerian_Fraud.csv` can optionally supplement advance-fee social engineering scams if explicitly documented. Companion files `TREC_05/06/07.csv` and `SpamAssasin.csv` **must be excluded** to avoid spam-vs-phishing conflation.

### B. Legitimate Email Datasets (`LEGITIMATE = 0`)
1. **Enron Email Dataset (CMU) / `Enron.csv` (Champa et al.)**
   - **Official Source:** `https://www.cs.cmu.edu/~enron/` (also packaged as `Enron.csv` in Champa et al.'s Zenodo/Figshare repository).
   - **License:** Public Domain via FERC / Academic & Research Use (with privacy sensitivity; employee-requested redactions applied).
   - **Volume & Format:** `517,401` cleaned corporate messages across ~150 users (`1999–2002`) in `maildir` RFC 822 plain-text format (attachments stripped), or curated `Subject`/`Body` pairs in `Enron.csv`.
   - **Masking:** Minimal address normalization (e.g., `no_address@enron.com`); no `[ORGANIZATION]` or `<|SIMBOL|>` placeholder masking.

---

## 3. Compatibility, Bias & Leakage Analysis
- **Schema Compatibility:** Both `Nazario.csv` and `Enron.csv` provide `subject` and `body` text without synthetic token masking, making them directly compatible for `predict_email(email_text)`.
- **Key Risks & Mitigations:**
  1. **Temporal & Corporate Vocabulary Shift (1999–2002 vs. 2015–2025+):** Enron is historical corporate energy email, whereas Nazario is modern brand/credential phishing. **Mitigation:** Exclude `sender`, `receiver`, `date`, and `source` metadata from features; inspect top TF-IDF weights during training to verify the model is not relying solely on Enron-specific jargon (`"enron"`, `"ferc"`, `"houston"`).
  2. **Duplicate Phishing Campaigns:** Nazario contains repeated phishing templates. **Mitigation:** Deduplicate normalized `(subject, body)` and apply group-aware stratified splitting.
  3. **Class Imbalance:** Sampling a balanced or stratified subset of `Enron.csv` alongside `Nazario.csv` prevents extreme class skew while preserving realistic priors.

---

## 4. Recommended Dataset Selection & Acquisition Plan

### Best Defensible Combination (`PHISHING = 1`, `LEGITIMATE = 0`)
- **`PHISHING = 1`:** `Nazario.csv` (optionally supplemented with `Nigerian_Fraud.csv` if documented as 419 social-engineering fraud)
- **`LEGITIMATE = 0`:** `Enron.csv` (curated CMU Enron legitimate corporate emails)

### Exact Acquisition Plan
1. Download `Nazario.csv` and `Enron.csv` from **Zenodo / Figshare** (*Phishing Email Curated Datasets* by Champa et al.) **or** download the raw Nazario `.mbox` files from `https://monkey.org/~jose/phishing/` and CMU Enron from `https://www.cs.cmu.edu/~enron/`.
2. Place the downloaded files into:
   - `email_phishing_detection/datasets/raw/Nazario.csv`
   - `email_phishing_detection/datasets/raw/Enron.csv`
3. Keep `meajor_cleaned_preprocessed.csv` preserved in `datasets/raw/` as an archived, audited-out source (do not feed it into training).
4. Once `Nazario.csv` and `Enron.csv` are in `datasets/raw/`, run schema inspection, deduplication, group-aware splitting, TF-IDF + Logistic Regression / Multinomial Naive Bayes training, and ThreatFusion API integration.
