"""Dataset loader and schema inspector for Mendeley and PhiUSIIL URL datasets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pandas as pd

from src.config import MENDELEY_FILENAME, PHIUSIIL_FILENAME, RAW_DATA_DIR, REPORTS_DIR


def inspect_single_dataset(df: pd.DataFrame, name: str, raw_url_col: str, label_col: str) -> Dict[str, Any]:
    """Generate a structured inspection report for a single URL dataset."""
    missing_counts = {str(k): int(v) for k, v in df.isna().sum().items() if v > 0}
    label_dist = {str(k): int(v) for k, v in df[label_col].value_counts(dropna=False).items()}
    dup_rows = int(df.duplicated().sum())
    dup_urls = int(df[raw_url_col].astype(str).str.strip().str.lower().duplicated().sum())

    return {
        "dataset_name": name,
        "n_rows": int(len(df)),
        "n_cols": int(df.shape[1]),
        "columns": list(df.columns),
        "dtypes": {str(k): str(v) for k, v in df.dtypes.items()},
        "raw_url_column": raw_url_col,
        "target_label_column": label_col,
        "missing_values": missing_counts,
        "total_missing_cells": int(df.isna().sum().sum()),
        "exact_duplicate_rows": dup_rows,
        "duplicate_normalized_urls": dup_urls,
        "unique_labels": list(label_dist.keys()),
        "label_distribution": label_dist,
    }


def load_raw_datasets(
    raw_dir: Path | str = RAW_DATA_DIR,
    nrows_mendeley: Optional[int] = None,
    nrows_phiusiil: Optional[int] = None,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Load both raw URL datasets without modifying the original files."""
    raw_path = Path(raw_dir)
    m_path = raw_path / MENDELEY_FILENAME
    p_path = raw_path / PHIUSIIL_FILENAME

    if not m_path.exists():
        raise FileNotFoundError(f"Mendeley dataset not found at {m_path}")
    if not p_path.exists():
        raise FileNotFoundError(f"PhiUSIIL dataset not found at {p_path}")

    df_mendeley = pd.read_csv(m_path, nrows=nrows_mendeley, low_memory=False)
    df_phiusiil = pd.read_csv(p_path, nrows=nrows_phiusiil, low_memory=False)
    return df_mendeley, df_phiusiil


def generate_dataset_inspection_report(
    df_mendeley: pd.DataFrame,
    df_phiusiil: pd.DataFrame,
    reports_dir: Path | str = REPORTS_DIR,
) -> Dict[str, Any]:
    """Create and save dataset_inspection.json covering both datasets and their overlap."""
    m_info = inspect_single_dataset(df_mendeley, MENDELEY_FILENAME, raw_url_col="url", label_col="type")
    p_info = inspect_single_dataset(df_phiusiil, PHIUSIIL_FILENAME, raw_url_col="URL", label_col="label")

    m_urls = set(df_mendeley["url"].astype(str).str.strip().str.lower())
    p_urls = set(df_phiusiil["URL"].astype(str).str.strip().str.lower())
    overlap_count = len(m_urls & p_urls)

    # Identify PhiUSIIL columns that are offline-lexical vs live-page-dependent
    phi_live_dependent = [
        "FILENAME", "LineOfCode", "LargestLineLength", "HasTitle", "Title",
        "DomainTitleMatchScore", "URLTitleMatchScore", "HasFavicon", "Robots",
        "IsResponsive", "NoOfURLRedirect", "NoOfSelfRedirect", "HasDescription",
        "NoOfPopup", "NoOfiFrame", "HasExternalFormSubmit", "HasSocialNet",
        "HasSubmitButton", "HasHiddenFields", "HasPasswordField", "HasCopyrightInfo",
        "NoOfImage", "NoOfCSS", "NoOfJS", "NoOfSelfRef", "NoOfEmptyRef",
        "NoOfExternalRef", "URLSimilarityIndex", "TLDLegitimateProb", "URLCharProb",
    ]

    report = {
        "datasets": {
            "mendeley": m_info,
            "phiusiil": p_info,
        },
        "cross_dataset_normalized_url_overlap": int(overlap_count),
        "phiusiil_excluded_non_deployable_columns": [c for c in phi_live_dependent if c in df_phiusiil.columns],
        "schema_compatibility_note": (
            "Mendeley provides raw (url, type). PhiUSIIL provides (URL, label) plus 54 precomputed features, "
            "many of which require live HTML crawling or reference-corpus statistics. "
            "Both datasets are unified via offline lexical feature extraction from the raw URL string."
        ),
    }

    r_dir = Path(reports_dir)
    r_dir.mkdir(parents=True, exist_ok=True)
    with open(r_dir / "dataset_inspection.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return report
