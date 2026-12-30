"""Universal input-type router (URL vs Email vs Network), tested-sample store, and feedback candidate trainer."""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import joblib
from flask import Blueprint, jsonify, request
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import Pipeline

from integration.explainability.email_explainer import explain_email_prediction
from integration.explainability.network_explainer import explain_network_prediction
from integration.explainability.url_explainer import explain_url_prediction
from integration.monitoring.event_manager import emit_scan_and_incident_updates
from integration.response_formatter import adapt_scan_response
from integration.storage.db import list_tested_samples, save_tested_sample, update_tested_sample_label
from integration.threat_intelligence.incident_manager import process_scan_for_intelligence
from integration.verification.decision_engine import verify_website

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_PREDICTORS: Dict[str, Callable[[Any], Dict[str, Any]]] = {}


def register_predictors(predictors: Dict[str, Callable[[Any], Dict[str, Any]]]) -> None:
    _PREDICTORS.update(predictors)


def _call_module_predictor(module_name: str, payload: Any) -> Dict[str, Any]:
    fn = _PREDICTORS.get(module_name)
    if fn is not None:
        return fn(payload)
    raise RuntimeError(f"Predictor for module '{module_name}' is not registered.")

auto_bp = Blueprint("auto_scanner", __name__)

CANDIDATE_DIR = Path(__file__).resolve().parent.parent / "data" / "feedback_candidates"

_NETWORK_HINT_KEYS = {
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Fwd Packet Length Max",
    "Bwd Packet Length Std",
}

_URL_REGEX = re.compile(
    r"^(?:(?:https?|ftp)://\S+|www\.\S+|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:/\S*)?)$",
    re.IGNORECASE,
)


def classify_input_type(raw_input: Any) -> Tuple[str, str, Any]:
    """Distinguish arbitrary user input into 'network', 'url', or 'email'."""
    if isinstance(raw_input, dict):
        if "subject" in raw_input or "body" in raw_input or "email_text" in raw_input:
            return "email", "Detected structured email payload (subject/body fields).", raw_input
        if "url" in raw_input and len(raw_input) == 1:
            return "url", "Detected structured URL payload.", str(raw_input["url"]).strip()
        return "network", "Detected structured JSON dictionary matching network flow telemetry.", raw_input

    text = str(raw_input or "").strip()
    if not text:
        raise ValueError("Input cannot be empty.")

    # Try JSON parsing for network flow dictionaries
    if text.startswith("{") and text.endswith("}"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                if "subject" in parsed or "body" in parsed or "email_text" in parsed:
                    return "email", "Detected JSON email payload (subject/body).", parsed
                if any(k in parsed for k in _NETWORK_HINT_KEYS) or len(parsed) >= 5:
                    return (
                        "network",
                        "Detected JSON object with network flow feature keys.",
                        parsed,
                    )
        except Exception:
            pass

    # Single-line URL / domain detection (no whitespace/newlines)
    if "\n" not in text and "\r" not in text and not any(ch.isspace() for ch in text):
        if _URL_REGEX.match(text):
            return "url", "Detected single-line URL or domain link format.", text

    return "email", "Detected multi-word or message text; routing to Email Phishing detector.", text


def _build_preview(module: str, normalized_payload: Any) -> str:
    if module == "url":
        return str(normalized_payload)[:140]
    if module == "network":
        keys = list(normalized_payload.keys())[:4] if isinstance(normalized_payload, dict) else []
        port = normalized_payload.get("Destination Port", "N/A") if isinstance(normalized_payload, dict) else "N/A"
        return f"Flow(port={port}, keys={','.join(keys)})"
    # Privacy-conscious email preview: SHA-256 + length only
    raw_str = json.dumps(normalized_payload, sort_keys=True) if isinstance(normalized_payload, dict) else str(normalized_payload)
    digest = hashlib.sha256(raw_str.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"email_sha256:{digest} ({len(raw_str)} chars)"


@auto_bp.route("/api/scan/auto", methods=["POST"])
def scan_auto():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"status": "error", "error": "JSON body is required."}), 400

    raw_input = data.get("input", data.get("text", data.get("payload")))
    if raw_input is None or (isinstance(raw_input, str) and not raw_input.strip()):
        return jsonify({"status": "error", "error": "Field 'input' cannot be empty."}), 400

    try:
        detected_type, reason, parsed_payload = classify_input_type(raw_input)
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400

    explanation = None
    try:
        if detected_type == "url":
            raw_res = _call_module_predictor("url", parsed_payload)
            scan_result = adapt_scan_response(raw_res, "url")
            try:
                verify_res = verify_website(parsed_payload)
                v_cls = str(verify_res.get("classification") or "").upper()
                v_reason = str(verify_res.get("reason") or "").strip()
                if v_cls in {"MALICIOUS", "GOVERNMENT_RESTRICTED"}:
                    scan_result["prediction"] = "PHISHING" if v_cls == "MALICIOUS" else v_cls
                    v_risk = float((verify_res.get("ml_risk") or {}).get("risk_score") or 100.0)
                    scan_result["risk_score"] = max(float(scan_result.get("risk_score") or 0.0), v_risk)
                    if v_reason:
                        scan_result["reasons"] = [v_reason, *(scan_result.get("reasons") or [])]
                elif v_cls in {"UNVERIFIED", "SUSPICIOUS"} and str(scan_result.get("prediction", "")).upper() in {"BENIGN", "LEGITIMATE"}:
                    scan_result["prediction"] = v_cls
                    if v_reason:
                        scan_result["reasons"] = [v_reason, *(scan_result.get("reasons") or [])]
            except Exception:
                pass
            try:
                explanation = explain_url_prediction(parsed_payload)
            except Exception:
                explanation = None
            intel_raw = {"url": parsed_payload}
            target_summary = parsed_payload[:120]
        elif detected_type == "network":
            raw_res = _call_module_predictor("network", parsed_payload)
            scan_result = adapt_scan_response(raw_res, "network")
            try:
                explanation = explain_network_prediction(parsed_payload)
            except Exception:
                explanation = None
            intel_raw = parsed_payload
            target_summary = "Network flow"
        else:
            if isinstance(parsed_payload, dict):
                subj = str(parsed_payload.get("subject", "") or "")
                body = str(parsed_payload.get("body", parsed_payload.get("email_text", "")) or "")
                combined = f"{subj}\n{body}".strip()
            else:
                combined = str(parsed_payload)
            raw_res = _call_module_predictor("email", combined)
            scan_result = adapt_scan_response(raw_res, "email")
            # Inspect embedded URLs inside pasted email content so malicious/user-blocked links escalate the verdict
            embedded_urls = list(dict.fromkeys(re.findall(r"https?://[^\s\"'<>()]+", combined, flags=re.IGNORECASE)))[:5]
            for emb_url in embedded_urls:
                emb_clean = emb_url.rstrip(".,;!?)]")
                try:
                    u_res = _call_module_predictor("url", emb_clean)
                    u_pred = str(u_res.get("prediction") or "").upper()
                    u_risk = float(u_res.get("risk_score") or 0.0)
                    v_res = verify_website(emb_clean)
                    v_cls = str(v_res.get("classification") or "").upper()
                    if u_pred in {"PHISHING", "MALICIOUS"} or v_cls in {"MALICIOUS", "GOVERNMENT_RESTRICTED"}:
                        scan_result["prediction"] = "PHISHING"
                        scan_result["risk_score"] = max(float(scan_result.get("risk_score") or 0.0), u_risk, 90.0 if v_cls in {"MALICIOUS", "GOVERNMENT_RESTRICTED"} else 0.0)
                        scan_result["reasons"] = [
                            f"Embedded malicious/phishing URL detected: {emb_clean}",
                            *(scan_result.get("reasons") or []),
                        ]
                except Exception:
                    continue
            try:
                explanation = explain_email_prediction(combined)
            except Exception:
                explanation = None
            intel_raw = {"email_text": combined}
            target_summary = "Email message"
    except ValueError as exc:
        return jsonify({"status": "error", "error": str(exc)}), 400

    sample_id = f"SMP-{uuid.uuid4().hex[:10].upper()}"
    now_iso = datetime.now(timezone.utc).isoformat()
    stored_payload: Dict[str, Any]
    if detected_type == "email":
        # Store privacy-safe hash + token features instead of raw email text
        stored_payload = {
            "sha256": hashlib.sha256(str(intel_raw.get("email_text", "")).encode("utf-8", errors="ignore")).hexdigest(),
            "top_tokens": [f.get("feature") for f in (explanation or {}).get("top_features", [])[:10]],
        }
    elif detected_type == "url":
        stored_payload = {"url": parsed_payload}
    else:
        stored_payload = parsed_payload if isinstance(parsed_payload, dict) else {"flow": parsed_payload}

    save_tested_sample(
        {
            "sample_id": sample_id,
            "module": detected_type,
            "input_preview": _build_preview(detected_type, parsed_payload),
            "payload": stored_payload,
            "prediction": scan_result["prediction"],
            "risk_score": scan_result["risk_score"],
            "analyst_label": None,
            "model_version": scan_result["model_version"],
            "created_at": now_iso,
        }
    )

    try:
        intel_res = process_scan_for_intelligence(
            module=detected_type,
            raw_input=intel_raw,
            response_payload=scan_result,
            explainability=explanation,
            target_summary=target_summary,
        )
        emit_scan_and_incident_updates(intel_res)
    except Exception:
        intel_res = None

    return jsonify(
        {
            "detected_type": detected_type,
            "detection_reason": reason,
            "scan_result": scan_result,
            "explanation": explanation,
            "sample_id": sample_id,
            "incident_id": ((intel_res or {}).get("incident") or {}).get("incident_id"),
        }
    )


@auto_bp.route("/api/tested-data", methods=["GET"])
def get_tested_data():
    module = request.args.get("module", "all")
    limit = int(request.args.get("limit", 100))
    samples = list_tested_samples(module=module, limit=limit)
    counts = {"url": 0, "email": 0, "network": 0, "labelled": 0}
    for s in samples:
        m = s.get("module")
        if m in counts:
            counts[m] += 1
        if s.get("analyst_label"):
            counts["labelled"] += 1
    return jsonify({"count": len(samples), "counts": counts, "samples": samples})


@auto_bp.route("/api/tested-data/<sample_id>/label", methods=["POST"])
def label_tested_sample(sample_id: str):
    data = request.get_json(silent=True) or {}
    label = str(data.get("analyst_label", "")).strip().upper()
    if label not in {"BENIGN", "LEGITIMATE", "PHISHING", "ATTACK"}:
        return jsonify({"status": "error", "error": "analyst_label must be BENIGN, LEGITIMATE, PHISHING, or ATTACK."}), 400
    ok = update_tested_sample_label(sample_id, label)
    if not ok:
        return jsonify({"status": "error", "error": f"Sample {sample_id} not found."}), 404
    return jsonify({"sample_id": sample_id, "analyst_label": label})


@auto_bp.route("/api/tested-data/train-candidate", methods=["POST"])
def train_candidate_from_tested():
    """Train a separate candidate model from saved tested URL/Email samples without overwriting frozen models."""
    data = request.get_json(silent=True) or {}
    module = str(data.get("module", "url")).strip().lower()
    use_model_predictions = bool(data.get("use_model_predictions", True))

    if module not in {"url", "email"}:
        return jsonify(
            {
                "status": "error",
                "error": "Candidate feedback training currently supports 'url' or 'email' tested samples.",
            }
        ), 400

    samples = list_tested_samples(module=module, limit=1000)
    texts: List[str] = []
    labels: List[int] = []

    for s in samples:
        raw_lbl = s.get("analyst_label") or (s.get("prediction") if use_model_predictions else None)
        if not raw_lbl:
            continue
        lbl_upper = str(raw_lbl).upper()
        y = 1 if lbl_upper in {"PHISHING", "ATTACK", "MALICIOUS"} else 0

        payload = s.get("payload") or {}
        if module == "url":
            txt = str(payload.get("url", "")).strip()
        else:
            tokens = payload.get("top_tokens") or []
            txt = " ".join(str(t) for t in tokens if t).strip()
        if txt:
            texts.append(txt)
            labels.append(y)

    unique_classes = set(labels)
    if len(texts) < 4 or len(unique_classes) < 2:
        return jsonify(
            {
                "status": "error",
                "error": (
                    f"Need at least 4 tested {module} samples across both safe and threat classes "
                    f"(found {len(texts)} samples, classes={sorted(unique_classes)})."
                ),
            }
        ), 400

    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(analyzer="char_wb" if module == "url" else "word", ngram_range=(2, 4) if module == "url" else (1, 2))),
            ("clf", LogisticRegression(max_iter=500, class_weight="balanced", random_state=42)),
        ]
    )

    min_class_count = min(labels.count(0), labels.count(1))
    cv_accuracy: Optional[float] = None
    if min_class_count >= 2:
        n_splits = min(3, min_class_count)
        cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
        scores = cross_val_score(pipeline, texts, labels, cv=cv, scoring="accuracy")
        cv_accuracy = round(float(scores.mean()), 4)

    pipeline.fit(texts, labels)
    CANDIDATE_DIR.mkdir(parents=True, exist_ok=True)
    out_path = CANDIDATE_DIR / f"{module}_feedback_candidate.pkl"
    joblib.dump(pipeline, out_path)

    return jsonify(
        {
            "status": "trained",
            "module": module,
            "samples_used": len(texts),
            "class_counts": {"safe": labels.count(0), "threat": labels.count(1)},
            "cv_accuracy": cv_accuracy,
            "artifact_path": str(out_path),
            "note": "Saved as a separate feedback candidate model; frozen baseline production models remain unchanged.",
        }
    )
