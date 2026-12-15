"""Location and jurisdiction configuration service for ThreatFusion AI."""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

SUPPORTED_COUNTRIES = {
    "IN": "India",
    "US": "United States",
    "GB": "United Kingdom",
    "EU": "European Union",
    "UNKNOWN": "Unknown / Unspecified",
}


def resolve_jurisdiction(
    user_country: Optional[str] = None,
    ip_country: Optional[str] = None,
    vpn_detected: bool = False,
) -> Dict[str, Any]:
    """Resolve applicable jurisdiction using explicit user setting first, with IP geolocation as supporting info."""
    env_default = os.environ.get("THREATFUSION_DEFAULT_COUNTRY", "UNKNOWN").strip().upper()
    u_code = (user_country or "").strip().upper()
    ip_code = (ip_country or "").strip().upper()

    if u_code and u_code in SUPPORTED_COUNTRIES:
        active = u_code
        source = "user_configured"
    elif ip_code and ip_code in SUPPORTED_COUNTRIES and not vpn_detected:
        active = ip_code
        source = "ip_geolocation_supporting"
    elif env_default in SUPPORTED_COUNTRIES:
        active = env_default
        source = "environment_default"
    else:
        active = "UNKNOWN"
        source = "unknown"

    inconsistency = bool(u_code and ip_code and u_code != "UNKNOWN" and ip_code != "UNKNOWN" and u_code != ip_code)
    return {
        "country_code": active,
        "country_name": SUPPORTED_COUNTRIES.get(active, "Unknown / Unspecified"),
        "source": source,
        "ip_country": ip_code or None,
        "vpn_detected": bool(vpn_detected),
        "location_inconsistency": inconsistency,
    }
