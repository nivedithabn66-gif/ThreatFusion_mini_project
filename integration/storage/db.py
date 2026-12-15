"""Thread-safe SQLite persistence for ThreatFusion AI incidents, scan metadata, indicators, and feedback."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "threatfusion.db"


def get_db_path() -> Path:
    env_path = os.environ.get("THREATFUSION_DB_PATH")
    p = Path(env_path) if env_path else DEFAULT_DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(get_db_path()), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create tables if they do not exist."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                module TEXT NOT NULL,
                prediction TEXT NOT NULL,
                attack_type TEXT,
                risk_score REAL NOT NULL,
                confidence REAL,
                model_version TEXT NOT NULL,
                is_threat INTEGER NOT NULL,
                summary TEXT NOT NULL,
                indicators_json TEXT NOT NULL,
                explainability_json TEXT,
                incident_id TEXT
            );

            CREATE TABLE IF NOT EXISTS indicators (
                indicator_key TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                value TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                occurrence_count INTEGER NOT NULL,
                max_risk_score REAL NOT NULL,
                modules_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score REAL NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                summary TEXT NOT NULL,
                scoring_methodology TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                event_ids_json TEXT NOT NULL,
                indicators_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS analyst_feedback (
                feedback_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                verdict TEXT NOT NULL,
                notes TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tested_samples (
                sample_id TEXT PRIMARY KEY,
                module TEXT NOT NULL,
                input_preview TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prediction TEXT NOT NULL,
                risk_score REAL NOT NULL,
                analyst_label TEXT,
                model_version TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scan_events_ts ON scan_events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_scan_events_mod ON scan_events(module);
            CREATE INDEX IF NOT EXISTS idx_scan_events_inc ON scan_events(incident_id);
            CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_tested_samples_mod ON tested_samples(module, created_at DESC);
            """
        )


def save_scan_event(event: Dict[str, Any]) -> None:
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO scan_events (
                event_id, timestamp, module, prediction, attack_type, risk_score,
                confidence, model_version, is_threat, summary, indicators_json,
                explainability_json, incident_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["event_id"],
                event["timestamp"],
                event["module"],
                event["prediction"],
                event.get("attack_type"),
                float(event["risk_score"]),
                event.get("confidence"),
                event["model_version"],
                1 if event["is_threat"] else 0,
                event["summary"],
                json.dumps(event.get("indicators", [])),
                json.dumps(event.get("explainability")) if event.get("explainability") else None,
                event.get("incident_id"),
            ),
        )


def list_scan_events(limit: int = 100, module: Optional[str] = None) -> List[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        if module:
            rows = conn.execute(
                "SELECT * FROM scan_events WHERE module = ? ORDER BY timestamp DESC LIMIT ?",
                (module, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM scan_events ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["is_threat"] = bool(d["is_threat"])
        d["indicators"] = json.loads(d.pop("indicators_json") or "[]")
        exp = d.pop("explainability_json")
        d["explainability"] = json.loads(exp) if exp else None
        out.append(d)
    return out


def upsert_indicator(ind_type: str, value: str, timestamp: str, risk_score: float, module: str) -> Dict[str, Any]:
    init_db()
    key = f"{ind_type}:{value}"
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM indicators WHERE indicator_key = ?", (key,)).fetchone()
        if row:
            mods = sorted(set(json.loads(row["modules_json"])) | {module})
            cnt = int(row["occurrence_count"]) + 1
            max_r = max(float(row["max_risk_score"]), float(risk_score))
            conn.execute(
                """
                UPDATE indicators
                SET last_seen = ?, occurrence_count = ?, max_risk_score = ?, modules_json = ?
                WHERE indicator_key = ?
                """,
                (timestamp, cnt, max_r, json.dumps(mods), key),
            )
            return {
                "indicator_key": key,
                "indicator_type": ind_type,
                "value": value,
                "occurrence_count": cnt,
                "max_risk_score": max_r,
                "modules": mods,
            }
        else:
            mods = [module]
            conn.execute(
                """
                INSERT INTO indicators (
                    indicator_key, indicator_type, value, first_seen, last_seen,
                    occurrence_count, max_risk_score, modules_json
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (key, ind_type, value, timestamp, timestamp, float(risk_score), json.dumps(mods)),
            )
            return {
                "indicator_key": key,
                "indicator_type": ind_type,
                "value": value,
                "occurrence_count": 1,
                "max_risk_score": float(risk_score),
                "modules": mods,
            }


def list_indicators(limit: int = 200) -> List[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM indicators ORDER BY occurrence_count DESC, last_seen DESC LIMIT ?",
            (limit,),
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["modules"] = json.loads(d.pop("modules_json") or "[]")
        out.append(d)
    return out


def save_incident(incident: Dict[str, Any]) -> None:
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO incidents (
                incident_id, title, severity, risk_score, status, created_at, updated_at,
                summary, scoring_methodology, evidence_json, event_ids_json, indicators_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident["incident_id"],
                incident["title"],
                incident["severity"],
                float(incident["risk_score"]),
                incident["status"],
                incident["created_at"],
                incident["updated_at"],
                incident["summary"],
                incident["scoring_methodology"],
                json.dumps(incident["evidence"]),
                json.dumps(incident["event_ids"]),
                json.dumps(incident["indicators"]),
            ),
        )


def list_incidents(limit: int = 100) -> List[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_row_to_incident(r) for r in rows]


def get_incident(incident_id: str) -> Optional[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    return _row_to_incident(row) if row else None


def _row_to_incident(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    d["evidence"] = json.loads(d.pop("evidence_json") or "[]")
    d["event_ids"] = json.loads(d.pop("event_ids_json") or "[]")
    d["indicators"] = json.loads(d.pop("indicators_json") or "[]")
    return d


def save_feedback(feedback: Dict[str, Any]) -> None:
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO analyst_feedback (feedback_id, incident_id, verdict, notes, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                feedback["feedback_id"],
                feedback["incident_id"],
                feedback["verdict"],
                feedback.get("notes", ""),
                feedback["created_at"],
            ),
        )


def save_tested_sample(sample: Dict[str, Any]) -> None:
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO tested_samples (
                sample_id, module, input_preview, payload_json,
                prediction, risk_score, analyst_label, model_version, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sample["sample_id"],
                sample["module"],
                sample["input_preview"],
                json.dumps(sample["payload"]),
                sample["prediction"],
                float(sample["risk_score"]),
                sample.get("analyst_label"),
                sample["model_version"],
                sample["created_at"],
            ),
        )


def list_tested_samples(module: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    init_db()
    query = "SELECT * FROM tested_samples"
    params: List[Any] = []
    if module and module != "all":
        query += " WHERE module = ?"
        params.append(module)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(int(limit))
    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["payload"] = json.loads(d.pop("payload_json") or "{}")
        out.append(d)
    return out


def update_tested_sample_label(sample_id: str, analyst_label: str) -> bool:
    init_db()
    with get_connection() as conn:
        cur = conn.execute(
            "UPDATE tested_samples SET analyst_label = ? WHERE sample_id = ?",
            (analyst_label, sample_id),
        )
        return cur.rowcount > 0
