# Email Phishing Detection – Zenodo Acquisition & Compatibility Audit

**Source:** Official Zenodo Record `8339691` (`https://zenodo.org/records/8339691`)  
**Mode:** Download + Inspection Only (no models trained; raw CSVs and MeAJOR dataset preserved untouched).

---

## 1. Download & MD5 Checksum Verification

| File | Source URL | Size (Bytes) | Published & Actual MD5 | Checksum Match |
| :--- | :--- | :---: | :--- | :---: |
| `Nazario.csv` | `https://zenodo.org/api/records/8339691/files/Nazario.csv/content` | `7,811,841` (`7.45 MB`) | `4022d055bb7cf8602f30f768f652e91e` | **PASS (`True`)** |
| `Enron.csv` | `https://zenodo.org/api/records/8339691/files/Enron.csv/content` | `44,837,129` (`42.76 MB`) | `10489e0fdcc8af6fe62135c689367d40` | **PASS (`True`)** |

`meajor_cleaned_preprocessed.csv` remains preserved untouched in `email_phishing_detection/datasets/raw/`.

---

## 2. Independent Dataset Inspection

### A. `Nazario.csv`
- **Dimensions:** `1,565` rows × `7` columns (`sender`, `receiver`, `date`, `subject`, `body`, `urls`, `label`)
- **Missing Values:** `receiver` (`96`), `subject` (`4`), `date` (`1`); `0` missing in `body`, `label`, `sender`, `urls`.
- **Label Distribution:** `label = 1` (`1,565` rows, `100%`).
- **Duplicates & Artifacts:** `0` exact duplicate rows, `1` duplicate `(subject, body)`, `0` conflicting labels, `4` empty subjects, `2` empty bodies, and **`2` mbox metadata rows** (`"DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA"` — must be removed during preprocessing).

### B. `Enron.csv`
- **Dimensions:** `29,767` rows × `3` columns (`subject`, `body`, `label`)
- **Missing Values:** `subject` (`198`); `0` missing in `body`, `label`.
- **Label Distribution:** `label = 0` (`15,791` rows, `53.05%`) | `label = 1` (`13,976` rows, `46.95%`).
- **Duplicates:** `0` exact duplicate rows, `22` duplicate `(subject, body)`, `0` conflicting labels, `198` empty subjects, `0` empty bodies.

---

## 3. Label Semantics Verification (Critical Finding)
- **`Nazario.csv` (`label = 1`, `1,565` rows):** Verified **PHISHING** (`72.65%` contain phishing keywords such as `password`, `verify`, `account`, `bank`, `login`, `paypal`; `0.00%` contain classic bulk-spam keywords).
- **`Enron.csv` (`label = 0`, `15,791` rows):** Verified **LEGITIMATE** corporate Enron emails (`hpl nom`, `forwarded by`, `enron actuals`).
- **`Enron.csv` (`label = 1`, `13,976` rows):** Verified **SPAM** from the `enron-spam` corpus (e.g., `"want to lose up to 19 % weight . try adipren !"`, `"d - link dwl - g 510 ... @ $ 39 . 85"`, `13.15%` classic spam keywords). **These 13,976 spam rows MUST BE EXCLUDED** so spam is not conflated with phishing.

---

## 4. Compatibility & Leakage Audit
- **Common Schema:** `subject`, `body`, `label` (`Nazario`-only metadata columns `sender`, `receiver`, `date`, `urls` must be excluded to prevent source-presence leakage).
- **Cross-Dataset Overlap:** `0` exact `(subject, body)` duplicates between `Nazario.csv` and `Enron.csv`.
- **Class Imbalance (After Excluding Enron Spam):** `1,563` valid phishing rows (after removing `2` mbox internal folder rows) vs. `15,791` legitimate rows (~`9.0%` phishing / `91.0%` legitimate).
- **Formatting & Domain Bias Risks:**
  1. `Enron.csv` uses pre-tokenized punctuation spacing (e.g., `re : nom / actual vols`) and 1999–2002 Enron corporate vocabulary (`enron`, `ect`, `houston`), whereas `Nazario.csv` uses standard unspaced punctuation and modern phishing vocabulary.
  2. Normalization during preprocessing must normalize whitespace/punctuation consistently and strip `sender`/`receiver`/`date` metadata so the classifier does not learn formatting or Enron-identity shortcuts.

---

## 5. Final Verdict: **`READY WITH LIMITATIONS`**

`Nazario.csv` (`label = 1`, excluding 2 mbox folder artifacts) + `Enron.csv` (`label = 0` only, excluding 13,976 spam rows) **can legitimately be combined** for binary phishing-vs-legitimate classification (`PHISHING = 1`, `LEGITIMATE = 0`), provided preprocessing addresses:
1. Exclusion of `Enron.csv` `label = 1` (spam).
2. Removal of `2` `"FOLDER INTERNAL DATA"` rows in `Nazario.csv`.
3. Punctuation/whitespace normalization to bridge `Enron.csv` pre-tokenization vs. `Nazario.csv` raw text.
4. Class imbalance handling (`~1:10` ratio) via `class_weight="balanced"` during training only.
5. Group/dedup-aware stratified splitting on `(subject, body)`.
