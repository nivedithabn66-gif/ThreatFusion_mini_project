"""Thread-safe SQLite persistence for ThreatFusion AI incidents, scan metadata, indicators, and feedback."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "threatfusion.db"


def get_db_path() -> Path:
    env_path = os.environ.get("THREATFUSION_DB_PATH")
    p = Path(env_path) if env_path else DEFAULT_DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Open a configured SQLite connection, manage transaction, and always close."""
    conn = sqlite3.connect(str(get_db_path()), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        with conn:
            yield conn
    finally:
        conn.close()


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

            CREATE TABLE IF NOT EXISTS government_restrictions (
                restriction_id TEXT PRIMARY KEY,
                country_code TEXT NOT NULL,
                authority TEXT NOT NULL,
                legal_basis TEXT NOT NULL,
                order_reference TEXT NOT NULL,
                source_url TEXT NOT NULL,
                document_sha256 TEXT NOT NULL,
                scope TEXT NOT NULL,
                target TEXT NOT NULL,
                review_status TEXT NOT NULL,
                effective_date TEXT NOT NULL,
                expires_at TEXT,
                submitted_by TEXT NOT NULL,
                approved_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS restriction_audit_log (
                audit_id TEXT PRIMARY KEY,
                restriction_id TEXT NOT NULL,
                action TEXT NOT NULL,
                performed_by TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                previous_status TEXT,
                new_status TEXT NOT NULL,
                reason TEXT,
                FOREIGN KEY (restriction_id) REFERENCES government_restrictions(restriction_id)
            );

            CREATE TABLE IF NOT EXISTS false_positive_urls (
                fp_id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                original_risk_score REAL,
                notes TEXT,
                trained INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_blocked_urls (
                bn_id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                notes TEXT,
                trained INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scan_events_ts ON scan_events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_scan_events_mod ON scan_events(module);
            CREATE INDEX IF NOT EXISTS idx_scan_events_inc ON scan_events(incident_id);
            CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_tested_samples_mod ON tested_samples(module, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_gov_restr_country_status ON government_restrictions(country_code, review_status);
            CREATE INDEX IF NOT EXISTS idx_gov_restr_target ON government_restrictions(target);
            CREATE INDEX IF NOT EXISTS idx_gov_restr_status_exp ON government_restrictions(review_status, expires_at);
            CREATE INDEX IF NOT EXISTS idx_restr_audit_id_ts ON restriction_audit_log(restriction_id, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_fp_urls_domain ON false_positive_urls(domain);
            CREATE INDEX IF NOT EXISTS idx_fp_urls_url ON false_positive_urls(url);
            CREATE INDEX IF NOT EXISTS idx_user_blocked_domain ON user_blocked_urls(domain);
            CREATE INDEX IF NOT EXISTS idx_user_blocked_url ON user_blocked_urls(url);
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


def save_false_positive_url(record: Dict[str, Any]) -> None:
    init_db()
    norm_url = str(record["url"] or "").strip().split("#")[0]
    norm_domain = str(record.get("domain") or "").strip().lower().rstrip(".")
    with get_connection() as conn:
        conn.execute(
            "DELETE FROM user_blocked_urls WHERE url = ? OR (domain != '' AND domain = ?)",
            (norm_url, norm_domain),
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO false_positive_urls (
                fp_id, url, domain, original_risk_score, notes, trained, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["fp_id"],
                norm_url,
                norm_domain,
                record.get("original_risk_score"),
                record.get("notes", ""),
                int(record.get("trained", 1)),
                record["created_at"],
            ),
        )


def save_user_blocked_url(record: Dict[str, Any]) -> None:
    init_db()
    norm_url = str(record["url"] or "").strip().split("#")[0]
    norm_domain = str(record.get("domain") or "").strip().lower().rstrip(".")
    with get_connection() as conn:
        conn.execute(
            "DELETE FROM false_positive_urls WHERE url = ? OR (domain != '' AND domain = ?)",
            (norm_url, norm_domain),
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO user_blocked_urls (
                bn_id, url, domain, notes, trained, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                record["bn_id"],
                norm_url,
                norm_domain,
                record.get("notes", ""),
                int(record.get("trained", 1)),
                record["created_at"],
            ),
        )


def is_user_blocked_url(url: str, domain: str = "") -> Optional[Dict[str, Any]]:
    init_db()
    norm_url = str(url or "").strip().split("#")[0]
    norm_domain = str(domain or "").strip().lower().rstrip(".")
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM user_blocked_urls
            WHERE trained = 1 AND (url = ? OR (domain != '' AND domain = ?))
            ORDER BY created_at DESC LIMIT 1
            """,
            (norm_url, norm_domain),
        ).fetchone()
        return dict(row) if row else None


def is_false_positive_allowlisted(url: str, domain: str = "") -> Optional[Dict[str, Any]]:
    init_db()
    norm_url = str(url or "").strip().split("#")[0]
    norm_domain = str(domain or "").strip().lower().rstrip(".")
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM false_positive_urls
            WHERE trained = 1 AND (url = ? OR (domain != '' AND domain = ?))
            ORDER BY created_at DESC LIMIT 1
            """,
            (norm_url, norm_domain),
        ).fetchone()
        return dict(row) if row else None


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


# ---------------------------------------------------------------------------
# Government Restriction Registry & Audit Log (Step 2B)
# ---------------------------------------------------------------------------

def insert_restriction_with_audit(
    record: Dict[str, Any], audit_entry: Dict[str, Any]
) -> None:
    """Insert a new government restriction and its initial audit entry atomically."""
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO government_restrictions (
                restriction_id, country_code, authority, legal_basis,
                order_reference, source_url, document_sha256, scope, target,
                review_status, effective_date, expires_at, submitted_by,
                approved_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["restriction_id"],
                record["country_code"],
                record["authority"],
                record["legal_basis"],
                record["order_reference"],
                record["source_url"],
                record["document_sha256"],
                record["scope"],
                record["target"],
                record["review_status"],
                record["effective_date"],
                record.get("expires_at"),
                record["submitted_by"],
                record.get("approved_by"),
                record["created_at"],
                record["updated_at"],
            ),
        )
        conn.execute(
            """
            INSERT INTO restriction_audit_log (
                audit_id, restriction_id, action, performed_by,
                timestamp, previous_status, new_status, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_entry["audit_id"],
                audit_entry["restriction_id"],
                audit_entry["action"],
                audit_entry["performed_by"],
                audit_entry["timestamp"],
                audit_entry.get("previous_status"),
                audit_entry["new_status"],
                audit_entry.get("reason", ""),
            ),
        )


def get_restriction(restriction_id: str) -> Optional[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM government_restrictions WHERE restriction_id = ?",
            (restriction_id,),
        ).fetchone()
    return dict(row) if row else None


def list_restrictions(
    country_code: Optional[str] = None,
    review_status: Optional[str] = None,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    init_db()
    query = "SELECT * FROM government_restrictions WHERE 1=1"
    params: List[Any] = []
    if country_code:
        query += " AND UPPER(country_code) = UPPER(?)"
        params.append(country_code)
    if review_status:
        query += " AND review_status = ?"
        params.append(review_status)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(int(limit))
    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def transition_restriction_status(
    restriction_id: str,
    new_status: str,
    action: str,
    performed_by: str,
    audit_id: str,
    timestamp: str,
    reason: str = "",
    approved_by: Optional[str] = None,
    expected_previous_statuses: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Atomically transition a restriction's review_status and write an audit log entry."""
    init_db()
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM government_restrictions WHERE restriction_id = ?",
            (restriction_id,),
        ).fetchone()
        if not row:
            raise LookupError(f"Restriction '{restriction_id}' not found.")
        current = dict(row)
        prev_status = current["review_status"]
        if expected_previous_statuses and prev_status not in expected_previous_statuses:
            raise ValueError(
                f"Cannot transition from '{prev_status}' to '{new_status}'; "
                f"expected one of {expected_previous_statuses}."
            )
        new_approved_by = approved_by if approved_by is not None else current.get("approved_by")
        conn.execute(
            """
            UPDATE government_restrictions
            SET review_status = ?, approved_by = ?, updated_at = ?
            WHERE restriction_id = ?
            """,
            (new_status, new_approved_by, timestamp, restriction_id),
        )
        conn.execute(
            """
            INSERT INTO restriction_audit_log (
                audit_id, restriction_id, action, performed_by,
                timestamp, previous_status, new_status, reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                restriction_id,
                action,
                performed_by,
                timestamp,
                prev_status,
                new_status,
                reason,
            ),
        )
        updated = conn.execute(
            "SELECT * FROM government_restrictions WHERE restriction_id = ?",
            (restriction_id,),
        ).fetchone()
    return dict(updated)


def expire_outdated_restrictions(now_iso: str, audit_id_fn: Any) -> int:
    """Idempotently mark APPROVED restrictions with expires_at <= now_iso as EXPIRED and audit each."""
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT restriction_id, expires_at FROM government_restrictions
            WHERE review_status = 'APPROVED'
              AND expires_at IS NOT NULL
              AND expires_at != ''
            """
        ).fetchall()
        expired_ids: List[str] = []
        for r in rows:
            if r["expires_at"] <= now_iso:
                expired_ids.append(r["restriction_id"])
        for rid in expired_ids:
            conn.execute(
                """
                UPDATE government_restrictions
                SET review_status = 'EXPIRED', updated_at = ?
                WHERE restriction_id = ? AND review_status = 'APPROVED'
                """,
                (now_iso, rid),
            )
            conn.execute(
                """
                INSERT INTO restriction_audit_log (
                    audit_id, restriction_id, action, performed_by,
                    timestamp, previous_status, new_status, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id_fn(),
                    rid,
                    "AUTO_EXPIRE",
                    "system:expiration_job",
                    now_iso,
                    "APPROVED",
                    "EXPIRED",
                    f"Restriction expired at or before {now_iso}.",
                ),
            )
    return len(expired_ids)


def get_restriction_audit_log(restriction_id: str) -> List[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM restriction_audit_log
            WHERE restriction_id = ?
            ORDER BY timestamp ASC, audit_id ASC
            """,
            (restriction_id,),
        ).fetchall()
    return [dict(r) for r in rows]
