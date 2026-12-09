"""Automated tests for ThreatFusion AI Email Phishing Detection pipeline."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import pytest

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from src.predict import load_artifacts, predict_email
from src.preprocessing import (
    PROCESSED_DATA_DIR,
    RAW_DATA_DIR,
    load_and_prepare_datasets,
    normalize_email_text,
)
from src.train import MODELS_DIR, split_group_aware


def test_dataset_loading_and_filtering():
    df, stats = load_and_prepare_datasets(raw_dir=RAW_DATA_DIR, save_outputs=False)
    assert stats["enron_spam_excluded"] == 13976
    assert stats["nazario_internal_metadata_excluded"] == 2
    assert stats["combined_before_dedup"] == 17354
    assert set(df["label"].unique()) == {0, 1}
    assert set(df["source"].unique()) == {"nazario", "enron"}
    # Zero exact duplicate texts
    assert df["text"].is_unique


def test_text_preprocessing():
    raw_html = "<html><body><p>Urgent: Verify your account at https://evil.example.com/login !</p></body></html>"
    norm = normalize_email_text(raw_html)
    assert "<html" not in norm and "<p>" not in norm
    assert "https://evil.example.com/login" in norm
    assert "verify your account" in norm


def test_train_val_test_leakage_checks():
    df = pd.read_csv(PROCESSED_DATA_DIR / "email_dataset.csv", low_memory=False)
    tr_idx, va_idx, te_idx, info = split_group_aware(df)
    assert info["group_overlap_all_pairs"] == 0
    assert info["text_overlap_all_pairs"] == 0
    assert len(tr_idx) + len(va_idx) + len(te_idx) == len(df)


def test_saved_artifacts_and_fresh_prediction():
    arts = load_artifacts(models_dir=MODELS_DIR, force_reload=True)
    cfg = arts["model_config"]
    expected_keys = {"module", "prediction", "risk_score", "confidence", "reasons", "model_version"}

    phish_sample = (
        "Subject: Urgent Account Verification Required\n"
        "Dear customer, your PayPal account has been suspended. "
        "Click https://secure-verify-account.tk/login to confirm your password."
    )
    out_p = predict_email(phish_sample)
    assert set(out_p.keys()) == expected_keys
    assert out_p["module"] == "email"
    assert out_p["prediction"] == "PHISHING"
    assert 0.0 <= out_p["risk_score"] <= 100.0
    assert 0.0 <= out_p["confidence"] <= 1.0
    assert isinstance(out_p["reasons"], list) and len(out_p["reasons"]) >= 1
    assert out_p["model_version"] == cfg["model_version"]
    json.dumps(out_p)

    legit_sample = (
        "Subject: Weekly project meeting notes\n"
        "Hi team, please find attached the agenda for Thursday's sprint review at 10am."
    )
    out_l = predict_email(legit_sample)
    assert set(out_l.keys()) == expected_keys
    assert out_l["module"] == "email"
    assert out_l["prediction"] in {"PHISHING", "LEGITIMATE"}
    assert out_l["model_version"] == cfg["model_version"]


def test_empty_and_invalid_email_input():
    with pytest.raises(ValueError):
        predict_email("")
    with pytest.raises(ValueError):
        predict_email("   <p>   </p>  ")
    with pytest.raises(TypeError):
        predict_email(None)
    with pytest.raises(TypeError):
        predict_email(12345)
