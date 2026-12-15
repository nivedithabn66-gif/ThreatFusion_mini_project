"""Extensible trusted threat-intelligence provider architecture."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

DEFAULT_FEED_PATH = Path(__file__).resolve().parent.parent / "data" / "threat_intel_feed.json"


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _parse_cache_duration(cache_duration: Any) -> Optional[float]:
    """Parse Google protobuf Duration string (e.g., '300s', '3.500000000s') into positive seconds."""
    if not isinstance(cache_duration, str):
        return None
    s = cache_duration.strip()
    if not re.fullmatch(r"\d+(?:\.\d+)?s", s):
        return None
    try:
        secs = float(s[:-1])
        return secs if secs >= 0 else None
    except ValueError:
        return None


def _sanitize_error_detail(exc: Exception, api_key: str) -> str:
    msg = str(exc)
    if api_key:
        msg = msg.replace(api_key, "[REDACTED]")
    msg = re.sub(r"([?&]key=)[^&\s]+", r"\1[REDACTED]", msg)
    return msg


class GoogleSafeBrowsingProvider:
    """Google Safe Browsing API v5 (urls:search) provider configured via GOOGLE_SAFE_BROWSING_API_KEY."""

    name = "google_safe_browsing"

    def is_configured(self) -> bool:
        return bool(os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip())

    def lookup(self, url: str) -> Dict[str, Any]:
        api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        if not api_key:
            return {
                "provider": self.name,
                "status": "unconfigured",
                "verdict": "UNKNOWN",
                "retrieved_at": now_iso,
                "expires_at": None,
                "detail": "GOOGLE_SAFE_BROWSING_API_KEY not set.",
            }

        query = urllib.parse.urlencode({"urls": url, "key": api_key, "alt": "json"})
        endpoint = f"https://safebrowsing.googleapis.com/v5/urls:search?{query}"
        try:
            req = urllib.request.Request(endpoint, method="GET")
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError("Malformed Safe Browsing v5 response payload.")

            ttl_secs = _parse_cache_duration(body.get("cacheDuration"))
            expires_at = (now + timedelta(seconds=ttl_secs)).isoformat() if ttl_secs is not None else None

            threats = body.get("threats") or []
            if threats:
                threat_types = sorted(
                    {
                        str(tt)
                        for item in threats
                        if isinstance(item, dict)
                        for tt in (item.get("threatTypes") or ["THREAT"])
                    }
                )
                return {
                    "provider": self.name,
                    "status": "ok",
                    "verdict": "MALICIOUS",
                    "threat_types": threat_types,
                    "retrieved_at": now_iso,
                    "expires_at": expires_at,
                    "detail": f"Matched Safe Browsing v5 categories: {', '.join(threat_types)}",
                }
            return {
                "provider": self.name,
                "status": "ok",
                "verdict": "CLEAN",
                "retrieved_at": now_iso,
                "expires_at": expires_at,
                "detail": "No Safe Browsing v5 threat match.",
            }
        except Exception as exc:
            return {
                "provider": self.name,
                "status": "unavailable",
                "verdict": "UNKNOWN",
                "retrieved_at": now_iso,
                "expires_at": None,
                "detail": f"Provider error: {_sanitize_error_detail(exc, api_key)}",
            }


class LocalThreatFeedProvider:
    """Reputable phishing/malware feed reader (JSON feed via THREATFUSION_THREAT_FEED_PATH) with freshness checks."""

    name = "verified_threat_feed"

    def _feed_path(self) -> Path:
        env_p = os.environ.get("THREATFUSION_THREAT_FEED_PATH")
        return Path(env_p) if env_p else DEFAULT_FEED_PATH

    def is_configured(self) -> bool:
        return self._feed_path().exists()

    def lookup(self, url: str) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        path = self._feed_path()
        if not path.exists():
            return {
                "provider": self.name,
                "status": "unconfigured",
                "verdict": "UNKNOWN",
                "retrieved_at": now_iso,
                "expires_at": None,
                "detail": "No local threat-intelligence feed file configured.",
            }

        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            records = raw if isinstance(raw, list) else raw.get("records", [])
        except Exception as exc:
            return {
                "provider": self.name,
                "status": "unavailable",
                "verdict": "UNKNOWN",
                "retrieved_at": now_iso,
                "expires_at": None,
                "detail": f"Feed read error: {exc}",
            }

        parsed = urlsplit(url.strip())
        host = (parsed.hostname or "").lower()
        norm_url = url.strip().rstrip("/")
        matched_verdicts: List[Dict[str, Any]] = []
        expired_seen = False

        for rec in records:
            target = str(rec.get("target", "")).strip()
            scope = str(rec.get("scope", "url")).strip().lower()
            if not target:
                continue
            hit = (norm_url == target.rstrip("/")) if scope == "url" else (host == target.lower() or host.endswith(f".{target.lower()}"))
            if not hit:
                continue

            exp = _parse_iso(rec.get("expires_at"))
            if exp and now >= exp:
                expired_seen = True
                continue
            matched_verdicts.append(rec)

        if not matched_verdicts:
            return {
                "provider": self.name,
                "status": "ok",
                "verdict": "CLEAN",
                "retrieved_at": now_iso,
                "expires_at": None,
                "detail": "Expired feed entry ignored." if expired_seen else "No active feed match.",
            }

        verdicts = {str(r.get("verdict", "")).upper() for r in matched_verdicts}
        if "MALICIOUS" in verdicts and "SAFE" in verdicts:
            return {
                "provider": self.name,
                "status": "ok",
                "verdict": "CONFLICT",
                "retrieved_at": now_iso,
                "expires_at": matched_verdicts[0].get("expires_at"),
                "detail": "Conflicting threat-intelligence entries for target.",
            }
        if "MALICIOUS" in verdicts:
            rec = next(r for r in matched_verdicts if str(r.get("verdict", "")).upper() == "MALICIOUS")
            return {
                "provider": rec.get("source", self.name),
                "status": "ok",
                "verdict": "MALICIOUS",
                "threat_type": rec.get("threat_type", "phishing"),
                "retrieved_at": rec.get("retrieved_at") or now_iso,
                "expires_at": rec.get("expires_at"),
                "detail": rec.get("reason", "Confirmed by verified threat-intelligence feed."),
            }
        if "SAFE" in verdicts:
            rec = matched_verdicts[0]
            return {
                "provider": rec.get("source", self.name),
                "status": "ok",
                "verdict": "CLEAN",
                "retrieved_at": rec.get("retrieved_at") or now_iso,
                "expires_at": rec.get("expires_at"),
                "detail": rec.get("reason", "Verified clean by feed."),
            }

        return {
            "provider": self.name,
            "status": "ok",
            "verdict": "UNKNOWN",
            "retrieved_at": now_iso,
            "expires_at": None,
            "detail": "No conclusive verdict.",
        }


def query_all_intel_providers(url: str, extra_providers: Optional[List[Any]] = None) -> List[Dict[str, Any]]:
    providers = [GoogleSafeBrowsingProvider(), LocalThreatFeedProvider()]
    if extra_providers:
        providers.extend(extra_providers)
    return [p.lookup(url) for p in providers]
