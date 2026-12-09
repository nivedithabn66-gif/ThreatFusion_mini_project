"""Data cleaning, offline URL normalization, label mapping, and deduplication."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Tuple
from urllib.parse import urlsplit, urlunsplit

import pandas as pd

from src.config import (
    MENDELEY_LABEL_MAP,
    PHIUSIIL_LABEL_MAP,
    PROCESSED_DATA_DIR,
    REPORTS_DIR,
)


def normalize_url_offline(url: Any) -> str:
    """Normalize a URL string offline without making any network requests.

    - Strips leading/trailing whitespace
    - Lowercases scheme and hostname (preserving path/query case)
    - Adds http:// only if scheme is missing for parsing consistency? No: keep raw scheme if present,
      and if missing scheme, still parse cleanly.
    """
    if not isinstance(url, str):
        return ""
    raw = url.strip()
    if not raw:
        return ""

    # Remove control characters / newlines
    raw = raw.replace("\r", "").replace("\n", "").replace("\t", "")
    if "://" in raw:
        try:
            parts = urlsplit(raw)
            scheme = parts.scheme.lower()
            netloc = parts.netloc.lower()
            path = parts.path or ""
            if path == "/" and not parts.query and not parts.fragment:
                path = ""
            return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))
        except ValueError:
            return raw
    return raw


def extract_registered_domain_offline(url: str) -> str:
    """Extract normalized hostname/domain from a URL string offline for group-aware splitting."""
    if not url:
        return ""
    target = url if "://" in url else f"http://{url}"
    try:
        parsed = urlsplit(target)
        host = (parsed.hostname or "").lower().strip()
        if host.startswith("www."):
            host = host[4:]
        return host
    except Exception:
        return ""


def clean_mendeley_dataset(df_mendeley: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Clean and standardize the Mendeley URL dataset into (url, label, domain, source)."""
    initial_rows = len(df_mendeley)
    df = df_mendeley[["url", "type"]].copy()
    df["raw_label"] = df["type"].astype(str).str.strip().str.lower()

    # Keep only explicitly mapped labels (do not silently map unknown categories)
    valid_mask = df["raw_label"].isin(MENDELEY_LABEL_MAP.keys())
    excluded_ambiguous = int((~valid_mask).sum())
    df = df[valid_mask].copy()
    df["label"] = df["raw_label"].map(MENDELEY_LABEL_MAP).astype(int)

    df["url"] = df["url"].apply(normalize_url_offline)
    df = df[df["url"].str.len() > 0].copy()

    before_dup = len(df)
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dup - len(df)

    df["domain"] = df["url"].apply(extract_registered_domain_offline)
    df["source"] = "mendeley"
    out = df[["url", "label", "domain", "source"]].copy()

    summary = {
        "initial_rows": int(initial_rows),
        "excluded_ambiguous_or_unknown_labels": excluded_ambiguous,
        "duplicates_removed": int(duplicates_removed),
        "final_rows": int(len(out)),
        "label_mapping_applied": {"legitimate": 0, "phishing": 1},
        "class_counts": {str(k): int(v) for k, v in out["label"].value_counts().to_dict().items()},
    }
    return out, summary


def clean_phiusiil_dataset(df_phiusiil: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Clean and standardize the PhiUSIIL URL dataset into (url, label, domain, source)."""
    initial_rows = len(df_phiusiil)
    df = df_phiusiil[["URL", "label"]].copy()
    df = df.rename(columns={"URL": "url", "label": "raw_label"})

    valid_mask = df["raw_label"].isin(PHIUSIIL_LABEL_MAP.keys())
    excluded_ambiguous = int((~valid_mask).sum())
    df = df[valid_mask].copy()
    df["label"] = df["raw_label"].map(PHIUSIIL_LABEL_MAP).astype(int)

    df["url"] = df["url"].apply(normalize_url_offline)
    df = df[df["url"].str.len() > 0].copy()

    before_dup = len(df)
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dup - len(df)

    df["domain"] = df["url"].apply(extract_registered_domain_offline)
    df["source"] = "phiusiil"
    out = df[["url", "label", "domain", "source"]].copy()

    summary = {
        "initial_rows": int(initial_rows),
        "excluded_ambiguous_or_unknown_labels": excluded_ambiguous,
        "duplicates_removed": int(duplicates_removed),
        "final_rows": int(len(out)),
        "label_mapping_applied": {"1 (legitimate)": 0, "0 (phishing)": 1},
        "class_counts": {str(k): int(v) for k, v in out["label"].value_counts().to_dict().items()},
    }
    return out, summary


def integrate_and_deduplicate_datasets(
    m_clean: pd.DataFrame,
    p_clean: pd.DataFrame,
    processed_dir: Path | str = PROCESSED_DATA_DIR,
    reports_dir: Path | str = REPORTS_DIR,
    m_summary: Dict[str, Any] | None = None,
    p_summary: Dict[str, Any] | None = None,
    save_processed: bool = True,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Combine cleaned Mendeley & PhiUSIIL datasets, resolving cross-dataset duplicates & label conflicts."""
    combined = pd.concat([m_clean, p_clean], ignore_index=True)
    before_cross_dup = len(combined)

    # Identify conflicting labels on identical normalized URLs across datasets
    label_nunique = combined.groupby("url")["label"].nunique()
    conflicting_urls = set(label_nunique[label_nunique > 1].index)
    conflict_rows = int(combined["url"].isin(conflicting_urls).sum())
    if conflicting_urls:
        combined = combined[~combined["url"].isin(conflicting_urls)].copy()

    # Remove cross-dataset duplicate URLs
    after_conflict = len(combined)
    combined = combined.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    cross_duplicates_removed = after_conflict - len(combined)

    domain_overlap = len(set(m_clean["domain"]) & set(p_clean["domain"]) - {""})

    summary = {
        "mendeley": m_summary or {},
        "phiusiil": p_summary or {},
        "combined_before_dedup": int(before_cross_dup),
        "conflicting_label_urls_removed": len(conflicting_urls),
        "conflicting_label_rows_removed": conflict_rows,
        "cross_dataset_duplicates_removed": int(cross_duplicates_removed),
        "cross_dataset_domain_overlap_count": int(domain_overlap),
        "combined_final_rows": int(len(combined)),
        "combined_class_counts": {
            "BENIGN (0)": int((combined["label"] == 0).sum()),
            "PHISHING (1)": int((combined["label"] == 1).sum()),
        },
    }

    if save_processed:
        p_dir = Path(processed_dir)
        r_dir = Path(reports_dir)
        p_dir.mkdir(parents=True, exist_ok=True)
        r_dir.mkdir(parents=True, exist_ok=True)
        m_clean.to_csv(p_dir / "mendeley_clean.csv", index=False)
        p_clean.to_csv(p_dir / "phiusiil_clean.csv", index=False)
        combined.to_csv(p_dir / "combined_clean.csv", index=False)
        with open(r_dir / "preprocessing_summary.json", "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    return combined, summary
