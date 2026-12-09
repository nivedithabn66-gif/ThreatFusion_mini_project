"""Central configuration for ThreatFusion AI Malicious URL Detection."""

from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent.parent
DATASETS_DIR = MODULE_DIR / "datasets"
RAW_DATA_DIR = DATASETS_DIR / "raw"
PROCESSED_DATA_DIR = DATASETS_DIR / "processed"
MODELS_DIR = MODULE_DIR / "models"
EVALUATION_DIR = MODULE_DIR / "evaluation"
REPORTS_DIR = EVALUATION_DIR / "reports"

MENDELEY_FILENAME = "URL dataset.csv"
PHIUSIIL_FILENAME = "PhiUSIIL_Phishing_URL_Dataset.csv"

RANDOM_STATE = 42
TRAIN_SIZE = 0.70
VAL_SIZE = 0.15
TEST_SIZE = 0.15

# Explicit, documented label mappings (0 = BENIGN, 1 = PHISHING)
MENDELEY_LABEL_MAP = {
    "legitimate": 0,
    "phishing": 1,
}

# Verified on actual PhiUSIIL rows: 1 = legitimate, 0 = phishing
PHIUSIIL_LABEL_MAP = {
    1: 0,
    0: 1,
}

CLASS_NAMES = {0: "BENIGN", 1: "PHISHING"}

MODEL_VERSIONS = {
    "Logistic Regression": "url_lr_v1",
    "Random Forest": "url_rf_v1",
    "XGBoost": "url_xgb_v1",
}

DEFAULT_RISK_THRESHOLDS = {
    "decision_threshold": 0.50,
    "low_max": 25.0,
    "medium_max": 50.0,
    "high_max": 75.0,
}

BEST_MODEL_FILE = MODELS_DIR / "best_url_model.pkl"
FEATURE_EXTRACTOR_FILE = MODELS_DIR / "url_feature_extractor.pkl"
SELECTED_FEATURES_FILE = MODELS_DIR / "selected_features.pkl"
LABEL_MAPPING_FILE = MODELS_DIR / "label_mapping.pkl"
MODEL_CONFIG_FILE = MODELS_DIR / "model_config.json"
EVALUATION_METRICS_FILE = MODELS_DIR / "evaluation_metrics.json"
