"""Narrow, evidence-backed trust registry for verified legitimate domains.

This is NOT a blanket allowlist bypass. It provides positive trust evidence only for
explicitly verified registrable domains (and their legitimate subdomains) that have
been manually curated. The decision engine still requires:
- no malicious/conflicting threat-intel verdicts
- no structural/suspicious indicators
- low ML lexical risk
- no provider outage

Lookalike domains, unrelated domains containing brand words, and partial-string matches
are never trusted.
"""

from __future__ import annotations

from typing import Any, Dict, Optional
from urllib.parse import urlparse

# Narrow verified registry. Each entry is an exact registrable domain (or exact domain)
# with explicit verification metadata. Subdomains are trusted only when include_subdomains=True.
_VERIFIED_DOMAINS: Dict[str, Dict[str, Any]] = {
    "hotstar.com": {
        "domain": "hotstar.com",
        "include_subdomains": True,
        "sources": ["verified_brand_registry:disney_hotstar"],
        "label": "Disney+ Hotstar (official)",
    },
    "jiohotstar.com": {
        "domain": "jiohotstar.com",
        "include_subdomains": True,
        "sources": ["verified_brand_registry:jiohotstar"],
        "label": "JioHotstar (official)",
    },
    "jiocinema.com": {
        "domain": "jiocinema.com",
        "include_subdomains": True,
        "sources": ["verified_brand_registry:jiocinema"],
        "label": "JioCinema (official)",
    },
}


def _host_from_url(url: str) -> str:
    try:
        return (urlparse(str(url).strip()).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def get_verified_trust_evidence(url: str) -> Optional[Dict[str, Any]]:
    """Return trust evidence only for exact verified domains/subdomains; else None."""
    host = _host_from_url(url)
    if not host:
        return None
    for domain, entry in _VERIFIED_DOMAINS.items():
        d = domain.lower()
        if host == d or (entry.get("include_subdomains", True) and host.endswith("." + d)):
            return {
                "verified": True,
                "domain": d,
                "matched_host": host,
                "sources": list(entry.get("sources") or ["verified_brand_registry"]),
                "label": entry.get("label", d),
            }
    return None
