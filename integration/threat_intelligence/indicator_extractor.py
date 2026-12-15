"""Indicator of Compromise (IOC) extraction from Email, URL, and Network inputs."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List
from urllib.parse import urlsplit

URL_REGEX = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _extract_from_url_string(raw_url: str) -> List[Dict[str, str]]:
    indicators: List[Dict[str, str]] = []
    cleaned = raw_url.strip().rstrip(".,;:!?")
    if not cleaned:
        return indicators

    indicators.append({"type": "url", "value": cleaned.lower()})
    parse_target = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        parsed = urlsplit(parse_target)
        host = (parsed.hostname or "").lower().strip()
        if host:
            if _is_ip(host):
                indicators.append({"type": "ip", "value": host})
            else:
                bare = host[4:] if host.startswith("www.") else host
                indicators.append({"type": "domain", "value": bare})
    except ValueError:
        pass
    return indicators


def extract_indicators(module: str, raw_input: Any, response_payload: Dict[str, Any]) -> List[Dict[str, str]]:
    """Extract verifiable IOCs without persisting sensitive raw email body text."""
    seen = set()
    out: List[Dict[str, str]] = []

    def _add(ind_type: str, value: str) -> None:
        key = (ind_type, value)
        if value and key not in seen:
            seen.add(key)
            out.append({"type": ind_type, "value": value})

    if module == "url" and isinstance(raw_input, str):
        for item in _extract_from_url_string(raw_input):
            _add(item["type"], item["value"])

    elif module == "email" and isinstance(raw_input, str):
        for match in URL_REGEX.findall(raw_input):
            for item in _extract_from_url_string(match):
                _add(item["type"], item["value"])

    elif module == "network":
        if isinstance(raw_input, dict):
            dport = raw_input.get("Destination Port")
            if dport is not None:
                try:
                    _add("port", f"tcp/{int(float(dport))}")
                except (ValueError, TypeError):
                    pass
            for ip_key in ("src_ip", "dst_ip", "Source IP", "Destination IP"):
                if ip_key in raw_input and isinstance(raw_input[ip_key], str) and _is_ip(raw_input[ip_key]):
                    _add("ip", raw_input[ip_key].strip())
        atk = response_payload.get("attack_type")
        if atk and atk != "BENIGN":
            _add("attack_pattern", str(atk))

    return out
