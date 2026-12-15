"""Offline lexical URL feature extractor (zero network/DNS/WHOIS dependencies)."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any, Dict, Iterable, List
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "webscr",
    "cmd",
    "auth",
    "wallet",
    "recover",
    "unlock",
    "suspend",
    "billing",
)

SENSITIVE_BRANDS = (
    "paypal",
    "apple",
    "amazon",
    "microsoft",
    "google",
    "facebook",
    "netflix",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "instagram",
    "whatsapp",
    "dropbox",
    "icloud",
    "adobe",
)

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "bit.do",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "click",
    "link", "info", "ru", "pw", "cc", "su", "buzz", "rest",
}

TWO_PART_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in",
    "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br",
    "co.za", "com.mx", "com.sg", "com.hk", "co.kr", "com.tw",
}


def extract_registrable_sld(hostname: str) -> str:
    """Extract the registrable second-level domain label (SLD) offline."""
    if not hostname or _is_ip_address(hostname):
        return ""
    parts = [p for p in hostname.lower().split(".") if p]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in TWO_PART_PUBLIC_SUFFIXES:
        return parts[-3]
    return parts[-2]


def analyze_brand_context(hostname: str, path: str, query: str) -> Dict[str, Any]:
    """Distinguish own-brand domain from hostname impersonation, path, or query usage."""
    host_l = (hostname or "").lower()
    path_l = (path or "").lower()
    query_l = (query or "").lower()
    sld = extract_registrable_sld(host_l)

    own_brand = 1 if sld in SENSITIVE_BRANDS else 0
    impersonated_brands = [br for br in SENSITIVE_BRANDS if br in host_l and br != sld]
    path_brands = [br for br in SENSITIVE_BRANDS if br in path_l and br != sld]
    query_brands = [br for br in SENSITIVE_BRANDS if br in query_l and br != sld]

    return {
        "sld": sld,
        "is_own_brand_domain": float(own_brand),
        "brand_impersonation_hostname": float(len(impersonated_brands)),
        "brand_in_path": float(len(path_brands)),
        "brand_in_query": float(len(query_brands)),
        "impersonated_brands": impersonated_brands,
        "path_brands": path_brands,
        "query_brands": query_brands,
    }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return float(-sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values()))


def _char_continuation_rate(text: str) -> float:
    """Longest consecutive run of same character class (alpha/digit/special) divided by length."""
    if not text:
        return 0.0
    max_alpha = max((len(m.group(0)) for m in re.finditer(r"[A-Za-z]+", text)), default=0)
    max_digit = max((len(m.group(0)) for m in re.finditer(r"[0-9]+", text)), default=0)
    max_spec = max((len(m.group(0)) for m in re.finditer(r"[^A-Za-z0-9]+", text)), default=0)
    return float((max_alpha + max_digit + max_spec) / len(text))


def _is_ip_address(hostname: str) -> int:
    if not hostname:
        return 0
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return 1
    except ValueError:
        return 0


def extract_url_features(url: str) -> Dict[str, float]:
    """Extract deterministic offline lexical features from a single URL string.

    Uses only the submitted URL string (zero HTTP, DNS, WHOIS, or external API calls).
    The exact same function is used during training, validation, testing, and inference.
    """
    if not isinstance(url, str):
        raise TypeError("URL must be a string.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    lower_url = cleaned.lower()
    parse_target = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        parsed = urlsplit(parse_target)
        scheme = parsed.scheme.lower() if "://" in cleaned else ""
        hostname = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        fragment = parsed.fragment or ""
        try:
            has_port = 1 if parsed.port is not None else 0
        except ValueError:
            has_port = 0
    except ValueError:
        scheme = lower_url.split("://", 1)[0] if "://" in lower_url else ""
        rest = lower_url.split("://", 1)[1] if "://" in lower_url else lower_url
        hostname = rest.split("/", 1)[0].split("?", 1)[0]
        path = ""
        query = ""
        fragment = ""
        has_port = 0

    url_len = len(cleaned)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)

    # TLD & subdomains
    is_ip = _is_ip_address(hostname)
    host_parts = [p for p in hostname.split(".") if p] if hostname else []
    tld = host_parts[-1] if (len(host_parts) >= 2 and not is_ip) else ""
    num_subdomains = max(0, len(host_parts) - 2) if not is_ip else 0

    num_dots = cleaned.count(".")
    num_hyphens = cleaned.count("-")
    num_underscores = cleaned.count("_")
    num_slashes = cleaned.count("/")
    num_qmarks = cleaned.count("?")
    num_equals = cleaned.count("=")
    num_ampersands = cleaned.count("&")
    num_at = cleaned.count("@")
    num_percent = cleaned.count("%")
    num_double_slashes = max(0, cleaned.count("//") - (1 if "://" in cleaned else 0))

    num_digits = sum(c.isdigit() for c in cleaned)
    num_letters = sum(c.isalpha() for c in cleaned)
    num_special = sum(not c.isalnum() for c in cleaned)

    tokens = [t for t in re.split(r"[^A-Za-z0-9]+", lower_url) if t]
    max_token_len = max((len(t) for t in tokens), default=0)

    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)
    brand_hits = sum(1 for br in SENSITIVE_BRANDS if br in lower_url)
    brand_ctx = analyze_brand_context(hostname, path, query)

    has_punycode = 1 if "xn--" in hostname else 0
    bare_host = hostname[4:] if hostname.startswith("www.") else hostname
    has_shortener = 1 if bare_host in URL_SHORTENERS else 0
    has_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    is_https = 1 if scheme == "https" else 0
    has_www = 1 if hostname.startswith("www.") else 0

    return {
        "url_length": float(url_len),
        "hostname_length": float(host_len),
        "path_length": float(path_len),
        "query_length": float(query_len),
        "fragment_length": float(len(fragment)),
        "tld_length": float(len(tld)),
        "num_dots": float(num_dots),
        "num_subdomains": float(num_subdomains),
        "num_digits": float(num_digits),
        "num_letters": float(num_letters),
        "digit_ratio": float(num_digits / max(url_len, 1)),
        "letter_ratio": float(num_letters / max(url_len, 1)),
        "num_special_chars": float(num_special),
        "special_char_ratio": float(num_special / max(url_len, 1)),
        "num_hyphens": float(num_hyphens),
        "num_underscores": float(num_underscores),
        "num_slashes": float(num_slashes),
        "num_question_marks": float(num_qmarks),
        "num_equal_signs": float(num_equals),
        "num_ampersands": float(num_ampersands),
        "num_at_symbols": float(num_at),
        "num_percent_signs": float(num_percent),
        "num_double_slashes": float(num_double_slashes),
        "is_https": float(is_https),
        "has_www": float(has_www),
        "has_ip_hostname": float(is_ip),
        "has_port": float(has_port),
        "has_punycode": float(has_punycode),
        "has_shortener": float(has_shortener),
        "has_suspicious_tld": float(has_suspicious_tld),
        "suspicious_keyword_count": float(keyword_hits),
        "sensitive_brand_count": float(brand_hits),
        "hostname_entropy": _shannon_entropy(hostname),
        "url_entropy": _shannon_entropy(cleaned),
        "char_continuation_rate": _char_continuation_rate(cleaned),
        "max_token_length": float(max_token_len),
        "path_to_url_ratio": float(path_len / max(url_len, 1)),
        "hostname_to_url_ratio": float(host_len / max(url_len, 1)),
    }


def extract_url_features_v3(url: str) -> Dict[str, float]:
    """Extract 39 domain-aware lexical features (V3) without altering V1/V2 extract_url_features keys."""
    base = extract_url_features(url)
    cleaned = str(url).strip()
    parse_target = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        parsed = urlsplit(parse_target)
        hostname = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
    except ValueError:
        hostname, path, query = "", "", ""
    brand_ctx = analyze_brand_context(hostname, path, query)
    v3_feats = {k: v for k, v in base.items() if k not in ("has_www", "sensitive_brand_count")}
    v3_feats["brand_impersonation_hostname"] = brand_ctx["brand_impersonation_hostname"]
    v3_feats["brand_in_path"] = brand_ctx["brand_in_path"]
    v3_feats["brand_in_query"] = brand_ctx["brand_in_query"]
    return v3_feats


LEXICAL_FEATURE_NAMES: List[str] = list(extract_url_features("https://www.example.com/path?a=1").keys())
LEXICAL_FEATURE_NAMES_V3: List[str] = list(extract_url_features_v3("https://www.example.com/path?a=1").keys())


class URLFeatureExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer converting raw URL strings into ordered lexical feature matrices."""

    def __init__(self, feature_names: List[str] | None = None):
        self.feature_names = feature_names or list(LEXICAL_FEATURE_NAMES)

    def fit(self, X: Iterable[str], y: Any = None) -> "URLFeatureExtractor":
        return self

    def transform(self, X: Iterable[str]) -> np.ndarray:
        if isinstance(X, pd.DataFrame):
            urls = X["url"].tolist() if "url" in X.columns else X.iloc[:, 0].tolist()
        elif isinstance(X, pd.Series):
            urls = X.tolist()
        else:
            urls = list(X)

        rows = []
        use_v3 = any(k in self.feature_names for k in ("brand_impersonation_hostname", "brand_in_path", "brand_in_query"))
        for u in urls:
            feats = extract_url_features_v3(str(u)) if use_v3 else extract_url_features(str(u))
            rows.append([feats[k] for k in self.feature_names])
        return np.asarray(rows, dtype=np.float32)

    def transform_df(self, urls: Iterable[str]) -> pd.DataFrame:
        arr = self.transform(urls)
        return pd.DataFrame(arr, columns=self.feature_names)
