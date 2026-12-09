"""Automated test suite for ThreatFusion AI Malicious URL Detection."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pytest

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from preprocessing.data_cleaning import (
    clean_mendeley_dataset,
    clean_phiusiil_dataset,
    integrate_and_deduplicate_datasets,
)
from preprocessing.data_loader import load_raw_datasets
from preprocessing.feature_engineering import LEXICAL_FEATURE_NAMES, extract_url_features
from src.config import RAW_DATA_DIR
from src.predict import load_artifacts, predict_url
from src.train import train_and_evaluate_pipeline


@pytest.fixture(scope="module")
def trained_subset_env(tmp_path_factory: pytest.TempPathFactory):
    """Train the URL pipeline on a representative subset of both real datasets."""
    tmp_dir = tmp_path_factory.mktemp("url_subset")
    models_dir = tmp_dir / "models"
    reports_dir = tmp_dir / "reports"
    processed_dir = tmp_dir / "processed"
    metrics = train_and_evaluate_pipeline(
        raw_dir=RAW_DATA_DIR,
        processed_dir=processed_dir,
        models_dir=models_dir,
        reports_dir=reports_dir,
        nrows_mendeley=1500,
        nrows_phiusiil=1500,
        save_processed=True,
        run_cross_dataset_check=False,
    )
    return {"models_dir": models_dir, "reports_dir": reports_dir, "metrics": metrics}


def test_dataset_loading_and_label_mapping():
    df_m, df_p = load_raw_datasets(raw_dir=RAW_DATA_DIR, nrows_mendeley=200, nrows_phiusiil=200)
    m_clean, m_sum = clean_mendeley_dataset(df_m)
    p_clean, p_sum = clean_phiusiil_dataset(df_p)

    assert set(m_clean["label"].unique()).issubset({0, 1})
    assert set(p_clean["label"].unique()).issubset({0, 1})
    # Verify PhiUSIIL google/real URLs map to 0 (BENIGN)
    assert p_sum["label_mapping_applied"]["1 (legitimate)"] == 0
    assert p_sum["label_mapping_applied"]["0 (phishing)"] == 1

    combined, _ = integrate_and_deduplicate_datasets(m_clean, p_clean, save_processed=False)
    assert combined["url"].is_unique


def test_offline_feature_extraction():
    feats = extract_url_features("https://www.google.com/search?q=test")
    assert list(feats.keys()) == LEXICAL_FEATURE_NAMES
    assert feats["is_https"] == 1.0
    assert feats["has_ip_hostname"] == 0.0

    ip_feats = extract_url_features("http://192.168.1.50/login/verify.php?user=admin")
    assert ip_feats["has_ip_hostname"] == 1.0
    assert ip_feats["is_https"] == 0.0
    assert ip_feats["suspicious_keyword_count"] >= 2.0


def test_training_and_artifact_persistence(trained_subset_env):
    models_dir = trained_subset_env["models_dir"]
    reports_dir = trained_subset_env["reports_dir"]

    for fname in [
        "best_url_model.pkl",
        "url_feature_extractor.pkl",
        "selected_features.pkl",
        "label_mapping.pkl",
        "model_config.json",
        "evaluation_metrics.json",
    ]:
        assert (models_dir / fname).exists(), f"Missing model artifact: {fname}"

    for rname in [
        "dataset_inspection.json",
        "preprocessing_summary.json",
        "class_distribution.png",
        "model_comparison.csv",
        "classification_report.json",
        "confusion_matrix.png",
        "roc_curve.png",
        "precision_recall_curve.png",
        "feature_importance.png",
        "final_evaluation.json",
    ]:
        assert (reports_dir / rname).exists(), f"Missing report artifact: {rname}"

    arts = load_artifacts(models_dir=models_dir, force_reload=True)
    assert len(arts["selected_features"]) == len(LEXICAL_FEATURE_NAMES)


def test_prediction_schema_benign_phishing_and_edge_cases(trained_subset_env):
    models_dir = trained_subset_env["models_dir"]
    expected_keys = {"module", "prediction", "risk_score", "confidence", "reasons", "model_version"}

    benign_out = predict_url("https://www.wikipedia.org/wiki/Cybersecurity", models_dir=models_dir)
    assert set(benign_out.keys()) == expected_keys
    assert benign_out["module"] == "url"
    assert benign_out["prediction"] in {"BENIGN", "PHISHING"}
    assert 0.0 <= benign_out["risk_score"] <= 100.0
    assert 0.0 <= benign_out["confidence"] <= 1.0
    assert isinstance(benign_out["reasons"], list) and len(benign_out["reasons"]) >= 1
    assert isinstance(benign_out["model_version"], str)
    json.dumps(benign_out)

    phish_out = predict_url(
        "http://192.168.10.55/secure-login-verify-paypal-account-update.php?cmd=auth",
        models_dir=models_dir,
    )
    assert set(phish_out.keys()) == expected_keys
    assert phish_out["module"] == "url"
    assert phish_out["prediction"] in {"BENIGN", "PHISHING"}
    json.dumps(phish_out)

    # Batch prediction
    batch = predict_url(
        ["https://www.python.org", "http://login-verify-account.tk/update"],
        models_dir=models_dir,
    )
    assert isinstance(batch, list) and len(batch) == 2

    # Invalid inputs
    with pytest.raises(ValueError):
        predict_url("", models_dir=models_dir)
    with pytest.raises(ValueError):
        predict_url("not a valid url", models_dir=models_dir)
    with pytest.raises(TypeError):
        predict_url(12345, models_dir=models_dir)
