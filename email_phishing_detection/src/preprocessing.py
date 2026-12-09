"""Preprocessing pipeline for ThreatFusion AI Email Phishing Detection.

Loads Nazario.csv (phishing) and Enron.csv (legitimate ham only, excluding spam),
normalizes subject and body text, removes internal mbox artifacts and exact duplicates,
and saves the cleaned dataset without modifying raw files.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path
from typing import Any, Dict, Tuple

import pandas as pd

MODULE_DIR = Path(__file__).resolve().parent.parent
RAW_DATA_DIR = MODULE_DIR / "datasets" / "raw"
PROCESSED_DATA_DIR = MODULE_DIR / "datasets" / "processed"
REPORTS_DIR = MODULE_DIR / "evaluation" / "reports"

HTML_TAG_RE = re.compile(r"<[^>]+>")
MULTI_WS_RE = re.compile(r"\s+")
# Normalize Enron-style spaced punctuation (e.g. "re : nom / actual" -> "re: nom / actual")
SPACED_PUNCT_RE = re.compile(r"\s+([.,:;!?])")


def normalize_email_text(text: Any) -> str:
    """Normalize email text while preserving phishing indicators (URLs, keywords, numbers)."""
    if not isinstance(text, str):
        return ""
    cleaned = html.unescape(text)
    cleaned = HTML_TAG_RE.sub(" ", cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = SPACED_PUNCT_RE.sub(r"\1", cleaned)
    cleaned = MULTI_WS_RE.sub(" ", cleaned).strip().lower()
    return cleaned


def compute_group_key(text: str) -> str:
    """Compute a deterministic hash key for grouping exact/near-identical normalized messages."""
    compact = re.sub(r"[^a-z0-9]", "", text.lower())
    # Prefix + full digest reduces accidental near-duplicate leakage across splits
    return hashlib.sha256(compact.encode("utf-8")).hexdigest()[:16]


def load_and_prepare_datasets(
    raw_dir: Path | str = RAW_DATA_DIR,
    processed_dir: Path | str = PROCESSED_DATA_DIR,
    reports_dir: Path | str = REPORTS_DIR,
    save_outputs: bool = True,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Load Nazario.csv and Enron.csv, filter invalid/spam rows, normalize, and deduplicate."""
    r_dir = Path(raw_dir)
    naz_path = r_dir / "Nazario.csv"
    enron_path = r_dir / "Enron.csv"

    if not naz_path.exists():
        raise FileNotFoundError(f"Nazario.csv not found at {naz_path}")
    if not enron_path.exists():
        raise FileNotFoundError(f"Enron.csv not found at {enron_path}")

    naz_raw = pd.read_csv(naz_path, low_memory=False)
    enron_raw = pd.read_csv(enron_path, low_memory=False)

    # 1. Exclude Nazario mbox internal folder metadata records
    naz_internal_mask = naz_raw["subject"].fillna("").astype(str).str.contains("FOLDER INTERNAL DATA", case=False)
    naz_internal_excluded = int(naz_internal_mask.sum())
    naz_df = naz_raw.loc[~naz_internal_mask, ["subject", "body", "label"]].copy()
    naz_df["source"] = "nazario"

    # Verify Nazario labels are strictly 1 (PHISHING)
    if not set(naz_df["label"].unique()).issubset({1}):
        raise ValueError(f"Unexpected labels in Nazario.csv: {naz_df['label'].unique()}")

    # 2. Exclude Enron label=1 (SPAM) records; keep only label=0 (LEGITIMATE)
    enron_spam_mask = enron_raw["label"] == 1
    enron_spam_excluded = int(enron_spam_mask.sum())
    enron_df = enron_raw.loc[enron_raw["label"] == 0, ["subject", "body", "label"]].copy()
    enron_df["source"] = "enron"

    # Combine common schema (excluding sender, receiver, date, urls metadata)
    combined = pd.concat([naz_df, enron_df], ignore_index=True)
    combined_before_dedup = len(combined)

    # 3. Handle missing subjects/bodies and combine into 'text'
    combined["subject_clean"] = combined["subject"].fillna("").astype(str).apply(normalize_email_text)
    combined["body_clean"] = combined["body"].fillna("").astype(str).apply(normalize_email_text)
    combined["text"] = (combined["subject_clean"] + " " + combined["body_clean"]).str.strip()
    combined["label"] = combined["label"].astype(int)

    # Drop completely empty combined messages if any
    empty_mask = combined["text"].str.len() == 0
    empty_dropped = int(empty_mask.sum())
    if empty_dropped > 0:
        combined = combined.loc[~empty_mask].copy()

    # 4. Remove exact duplicate normalized 'text' records (preserving label consistency)
    before_dup = len(combined)
    combined = combined.drop_duplicates(subset=["text"], keep="first").reset_index(drop=True)
    exact_duplicates_removed = before_dup - len(combined)

    # 5. Compute group_key for group-aware splitting
    combined["group_key"] = combined["text"].apply(compute_group_key)

    final_df = combined[["text", "label", "source", "group_key"]].copy()

    stats: Dict[str, Any] = {
        "nazario_raw_rows": int(len(naz_raw)),
        "nazario_internal_metadata_excluded": naz_internal_excluded,
        "nazario_valid_phishing_rows": int(len(naz_df)),
        "enron_raw_rows": int(len(enron_raw)),
        "enron_spam_excluded": enron_spam_excluded,
        "enron_valid_legitimate_rows": int(len(enron_df)),
        "combined_before_dedup": int(combined_before_dedup),
        "empty_messages_dropped": empty_dropped,
        "exact_normalized_duplicates_removed": int(exact_duplicates_removed),
        "final_rows": int(len(final_df)),
        "final_class_distribution": {
            "LEGITIMATE (0)": int((final_df["label"] == 0).sum()),
            "PHISHING (1)": int((final_df["label"] == 1).sum()),
        },
        "final_phishing_pct": round(100.0 * float((final_df["label"] == 1).mean()), 2),
        "unique_group_keys": int(final_df["group_key"].nunique()),
    }

    if save_outputs:
        p_dir = Path(processed_dir)
        rep_dir = Path(reports_dir)
        p_dir.mkdir(parents=True, exist_ok=True)
        rep_dir.mkdir(parents=True, exist_ok=True)
        final_df.to_csv(p_dir / "email_dataset.csv", index=False)
        with open(rep_dir / "preprocessing_stats.json", "w", encoding="utf-8") as f:
            json.dump(stats, f, indent=2)

    return final_df, stats


if __name__ == "__main__":
    df, st = load_and_prepare_datasets()
    print("Preprocessing completed:", json.dumps(st, indent=2))
