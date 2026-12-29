"""Central 6-state website trust & safety verification decision engine.

States:
  - TRUSTED: Confirmed SAFE by threat-intel + low ML risk + verified positive trust evidence
  - SAFE: Confirmed CLEAN by at least one configured threat-intel provider + low ML risk + no suspicious indicators
  - SUSPICIOUS: Meaningful structural, impersonation, untrusted-subdomain, or independent suspicious indicators
  - MALICIOUS: Confirmed by trusted threat-intelligence evidence
  - GOVERNMENT_RESTRICTED: Applicable APPROVED, effective, unexpired official restriction for jurisdiction
  - UNVERIFIED: Insufficient evidence, no configured provider CLEAN match, provider outage, or conflicting intel
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from integration.storage import db
from integration.verification.government_restrictions import check_government_restriction
from integration.verification.intel_providers import query_all_intel_providers
from integration.verification.location_service import resolve_jurisdiction
from integration.verification.trust_registry import get_verified_trust_evidence

_HIGH_RISK_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "vip", "cc", "click", "loan", "work"}
_MULTI_TENANT_PARENTS = {
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "appspot.com",
    "blogspot.com",
    "wordpress.com",
    "sites.google.com",
    "web.app",
    "firebaseapp.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
}
_SUSPICIOUS_STREAMING_OR_APK_RE = re.compile(
    r"(\.apk$|/download[-_]?apk|stream[-_]?free|watch[-_]?free|crack|keygen)",
    re.IGNORECASE,
)

_USER_LABELS = {
    "TRUSTED": "LEGITIMATE",
    "SAFE": "LEGITIMATE",
    "SUSPICIOUS": "SUSPICIOUS",
    "MALICIOUS": "NOT LEGITIMATE",
    "GOVERNMENT_RESTRICTED": "GOVERNMENT RESTRICTED",
    "UNVERIFIED": "UNVERIFIED",
}

def _user_label(classification: str) -> str:
    return _USER_LABELS.get(str(classification or '').upper(), "UNVERIFIED")

def _with_labels(result: Dict[str, Any]) -> Dict[str, Any]:
    cls = str(result.get("classification", "UNVERIFIED")).upper()
    result["classification"] = cls
    result["user_label"] = _user_label(cls)
    # Final security decision is the enforced outcome; distinct from raw ML prediction.
    result["final_decision"] = cls
    result["ml_prediction"] = (result.get("ml_risk") or {}).get("prediction")
    result["ml_confidence"] = (result.get("ml_risk") or {}).get("confidence")
    return result



def _assess_url_structure_and_trust(
    url: str,
    *,
    trust_evidence: Optional[Dict[str, Any]] = None,
    independent_suspicious_evidence: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Inspect structural URL signals and separate trust evidence from absence-of-threat."""
    parsed = urlparse((url or "").strip())
    host = (parsed.hostname or "").lower().rstrip(".")
    path_q = f"{parsed.path or ''}?{parsed.query or ''}"
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    suspicious_indicators: List[str] = list(independent_suspicious_evidence or [])

    if host.startswith("xn--") or ".xn--" in host:
        suspicious_indicators.append("Internationalized punycode domain (xn--) detected.")
    if "@" in (parsed.netloc or ""):
        suspicious_indicators.append("Embedded '@' userinfo in URL authority.")
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        suspicious_indicators.append("Raw IPv4 address used as hostname.")
    if tld in _HIGH_RISK_TLDS:
        suspicious_indicators.append(f"High-risk or commonly abused TLD (.{tld}).")
    if _SUSPICIOUS_STREAMING_OR_APK_RE.search(path_q):
        suspicious_indicators.append("Suspicious APK distribution or unverified streaming download pattern.")

    untrusted_subdomain_on_parent = False
    for parent in _MULTI_TENANT_PARENTS:
        if host != parent and host.endswith(f".{parent}"):
            untrusted_subdomain_on_parent = True
            suspicious_indicators.append(
                f"Subdomain hosted on multi-tenant user-content platform ({parent}); parent trust does not apply."
            )
            break

    # Positive trust requires explicit independent trust evidence (never HTTPS/age/low-ML alone)
    has_positive_trust = False
    trust_sources: List[str] = []
    if isinstance(trust_evidence, dict) and trust_evidence.get("verified") is True:
        scoped_host = str(trust_evidence.get("domain") or "").lower().strip().rstrip('.')
        # Never allow a multi-tenant subdomain or mismatched scope to inherit parent trust.
        # Allow exact domain or legitimate subdomain of the explicitly verified domain.
        scope_ok = False
        if scoped_host:
            scope_ok = (host == scoped_host) or host.endswith(f".{scoped_host}")
        if not untrusted_subdomain_on_parent and scope_ok:
            has_positive_trust = True
            trust_sources = list(trust_evidence.get("sources") or ["verified_trust_registry"])

    return {
        "host": host,
        "https": parsed.scheme.lower() == "https",
        "suspicious_indicators": suspicious_indicators,
        "untrusted_subdomain_on_parent": untrusted_subdomain_on_parent,
        "has_positive_trust": has_positive_trust,
        "trust_sources": trust_sources,
    }


def _verify_website_impl(
    url: str,
    *,
    ml_predictor: Callable[[str], Dict[str, Any]],
    user_country: Optional[str] = None,
    ip_country: Optional[str] = None,
    vpn_detected: bool = False,
    extra_providers: Optional[List[Any]] = None,
    trust_evidence: Optional[Dict[str, Any]] = None,
    independent_suspicious_evidence: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Evaluate a URL across government restrictions, threat intel, structural signals, trust evidence, and ML risk."""
    now_iso = datetime.now(timezone.utc).isoformat()
    # Narrow, explicit trust evidence (exact verified domain/subdomain only). Never a bypass:
    # malicious/conflict/suspicious/ML-risk/outage checks still run before TRUSTED/SAFE is possible.
    if trust_evidence is None:
        trust_evidence = get_verified_trust_evidence(url)
    loc = resolve_jurisdiction(user_country=user_country, ip_country=ip_country, vpn_detected=vpn_detected)
    cc = loc["country_code"]

    # Always compute URL V3 ML supporting risk evidence (never independently blocks)
    ml_res = ml_predictor(url)
    model_version = str(ml_res.get("model_version", "url_v3_lr"))
    ml_pred = str(ml_res.get("prediction", "UNCERTAIN")).upper()
    ml_risk = float(ml_res.get("risk_score", 50.0))

    structure = _assess_url_structure_and_trust(
        url,
        trust_evidence=trust_evidence,
        independent_suspicious_evidence=independent_suspicious_evidence,
    )

    # 1. Applicable verified government restriction for active jurisdiction
    gov_match = check_government_restriction(url, cc)
    if gov_match is not None:
        if gov_match.get("conflict"):
            sources = gov_match.get("evidence_sources") or ["Government Restriction Registry"]
            return {
                "url": url,
                "classification": "UNVERIFIED",
                "reason": gov_match.get(
                    "reason",
                    "Conflicting official restriction records found; conservative verification required.",
                ),
                "evidence_sources": sources,
                "source_timestamps": {src: now_iso for src in sources},
                "applicable_jurisdiction": loc,
                "model_version": model_version,
                "threat_intel_status": "conflicting_government_restrictions",
                "restriction_details": gov_match,
                "expires_at": None,
                "trust_assessment": {
                    "level": "UNVERIFIED",
                    "verified_trust": False,
                    "https": structure["https"],
                    "note": "Conflicting official restriction records require manual review.",
                },
                "ml_risk": {
                    "prediction": ml_pred,
                    "risk_score": ml_risk,
                    "confidence": ml_res.get("confidence"),
                    "reasons": ml_res.get("reasons", []),
                    "note": "ML risk score is supporting context only; conflicting official records require review.",
                },
            }

        return {
            "url": url,
            "classification": "GOVERNMENT_RESTRICTED",
            "reason": (
                f"Official restriction in {loc['country_name']} ({cc}) issued by {gov_match['authority']}"
                + (f" (Ref: {gov_match['order_reference']})" if gov_match.get("order_reference") else "")
            ),
            "evidence_sources": [gov_match["authority"]],
            "source_timestamps": {gov_match["authority"]: gov_match.get("retrieved_at") or now_iso},
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": "not_required_government_restriction",
            "restriction_details": gov_match,
            "expires_at": gov_match.get("expires_at"),
            "trust_assessment": {
                "level": "RESTRICTED",
                "verified_trust": False,
                "https": structure["https"],
                "note": "Official government/court restriction applies in active jurisdiction.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
                "note": "ML risk score is supporting context only; restriction is legal/official.",
            },
        }

    # 2. Query trusted threat-intelligence providers
    provider_results = query_all_intel_providers(url, extra_providers=extra_providers)
    source_timestamps = {p["provider"]: p["retrieved_at"] for p in provider_results}
    malicious_hits = [p for p in provider_results if p["verdict"] == "MALICIOUS"]
    # Absence of a match in a local blocklist ("No active feed match.") is NOT positive CLEAN verification
    clean_hits = [
        p
        for p in provider_results
        if p["verdict"] == "CLEAN"
        and not (
            p.get("provider") == "verified_threat_feed"
            and "no active feed match" in str(p.get("detail", "")).lower()
        )
    ]
    conflict_hits = [p for p in provider_results if p["verdict"] == "CONFLICT"]
    outage_hits = [p for p in provider_results if p["status"] == "unavailable"]

    ti_status = {
        p["provider"]: {"status": p["status"], "verdict": p["verdict"], "detail": p.get("detail", "")}
        for p in provider_results
    }

    # 3. Conflicting intelligence -> UNVERIFIED
    if conflict_hits or (malicious_hits and clean_hits):
        return {
            "url": url,
            "classification": "UNVERIFIED",
            "reason": "Conflicting threat-intelligence verdicts across providers; manual verification advised.",
            "evidence_sources": [p["provider"] for p in provider_results],
            "source_timestamps": source_timestamps,
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "UNVERIFIED",
                "verified_trust": False,
                "https": structure["https"],
                "note": "Conflicting provider verdicts.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
            },
        }

    # 4. Confirmed malicious threat intelligence -> MALICIOUS
    if malicious_hits:
        exp_candidates = [p.get("expires_at") for p in malicious_hits if p.get("expires_at")]
        return {
            "url": url,
            "classification": "MALICIOUS",
            "reason": "; ".join(p.get("detail", "Confirmed malicious by threat intelligence") for p in malicious_hits),
            "evidence_sources": [p["provider"] for p in malicious_hits],
            "source_timestamps": source_timestamps,
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": exp_candidates[0] if exp_candidates else None,
            "trust_assessment": {
                "level": "MALICIOUS",
                "verified_trust": False,
                "https": structure["https"],
                "note": "Confirmed malicious by trusted threat-intelligence provider.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
            },
        }

    # 4a. User-reported Not Legitimate training record -> MALICIOUS (block before preview)
    user_blocked = db.is_user_blocked_url(url, structure.get("hostname", ""))
    if user_blocked is not None:
        return {
            "url": url,
            "classification": "MALICIOUS",
            "reason": "Marked as Not Legitimate and trained by user feedback.",
            "evidence_sources": ["ThreatFusion User Block Training"],
            "source_timestamps": {"ThreatFusion User Block Training": user_blocked.get("created_at") or now_iso},
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "MALICIOUS",
                "verified_trust": False,
                "https": structure["https"],
                "note": "Learned from user Not Legitimate report in SQLite.",
            },
            "ml_risk": {
                "prediction": "PHISHING",
                "risk_score": 100.0,
                "confidence": 1.0,
                "reasons": ["Marked as Not Legitimate by user and trained as PHISHING/MALICIOUS."],
            },
        }

    # 4b. User-reported & trained false-positive allowlist -> SAFE (only when no gov restriction or malicious TI hit)
    fp_record = db.is_false_positive_allowlisted(url, structure.get("hostname", ""))
    if fp_record is not None:
        return {
            "url": url,
            "classification": "SAFE",
            "reason": "Verified SAFE from stored user false-positive training feedback.",
            "evidence_sources": ["ThreatFusion False-Positive Allowlist"],
            "source_timestamps": {"ThreatFusion False-Positive Allowlist": fp_record.get("created_at") or now_iso},
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "SAFE",
                "verified_trust": True,
                "https": structure["https"],
                "note": "Learned from user false-positive report in SQLite.",
            },
            "ml_risk": {
                "prediction": "BENIGN",
                "risk_score": 0.0,
                "confidence": 1.0,
                "reasons": ["Overridden as BENIGN/SAFE via user false-positive training record."],
            },
        }

    # 5. Provider outage -> UNVERIFIED (never treat outage as safe or malicious)
    if outage_hits:
        return {
            "url": url,
            "classification": "UNVERIFIED",
            "reason": "One or more threat-intelligence providers are unavailable; cannot verify safety.",
            "evidence_sources": [p["provider"] for p in outage_hits],
            "source_timestamps": source_timestamps,
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "UNVERIFIED",
                "verified_trust": False,
                "https": structure["https"],
                "note": "Verification service unavailable.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
            },
        }

    # 6. Meaningful suspicious structural / impersonation / independent indicators -> SUSPICIOUS
    if structure["suspicious_indicators"]:
        return {
            "url": url,
            "classification": "SUSPICIOUS",
            "reason": "; ".join(structure["suspicious_indicators"]),
            "evidence_sources": [model_version, "url_structural_analyzer"],
            "source_timestamps": {**source_timestamps, model_version: now_iso},
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "SUSPICIOUS",
                "verified_trust": False,
                "https": structure["https"],
                "indicators": structure["suspicious_indicators"],
                "note": "Suspicious structural, impersonation, or unverified-subdomain indicators detected.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
            },
        }

    # 7. ML suspicion without independent threat-intel confirmation -> UNVERIFIED (never MALICIOUS!)
    if ml_pred != "BENIGN" or ml_risk >= 40.0:
        return {
            "url": url,
            "classification": "UNVERIFIED",
            "reason": (
                "ML risk analysis flagged suspicious or borderline lexical patterns without independent threat-intelligence confirmation."
            ),
            "evidence_sources": [model_version],
            "source_timestamps": {**source_timestamps, model_version: now_iso},
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "UNVERIFIED",
                "verified_trust": False,
                "https": structure["https"],
                "note": "Elevated ML lexical risk without independent threat-intel confirmation.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
            },
        }

    # 8. Absence of any CLEAN threat-intel verification -> UNVERIFIED (never SAFE merely because no threat was found!)
    # Narrow exception: explicitly verified trust-registry domain (exact domain/subdomain) with no malicious/conflict/outage,
    # no suspicious indicators, and low ML risk can be classified TRUSTED/LEGITIMATE. This is NOT a blanket bypass.
    if not clean_hits:
        if structure["has_positive_trust"]:
            return {
                "url": url,
                "classification": "TRUSTED",
                "reason": "Verified trusted domain (explicit trust registry) with low ML lexical risk and no malicious/conflicting threat-intel signals.",
                "evidence_sources": [model_version, *structure["trust_sources"]],
                "source_timestamps": {**source_timestamps, model_version: now_iso},
                "applicable_jurisdiction": loc,
                "model_version": model_version,
                "threat_intel_status": ti_status,
                "restriction_details": None,
                "expires_at": None,
                "trust_assessment": {
                    "level": "TRUSTED",
                    "verified_trust": True,
                    "https": structure["https"],
                    "sources": structure["trust_sources"],
                    "note": "Explicit verified trust evidence; no malicious/conflicting intel; low ML risk.",
                },
                "ml_risk": {
                    "prediction": ml_pred,
                    "risk_score": ml_risk,
                    "confidence": ml_res.get("confidence"),
                    "reasons": ml_res.get("reasons", []),
                },
            }
        return {
            "url": url,
            "classification": "UNVERIFIED",
            "reason": (
                "No threat-intelligence provider actively verified this URL "
                "(absence of known threats or low ML score is not proof of legitimacy)."
            ),
            "evidence_sources": [model_version],
            "source_timestamps": {**source_timestamps, model_version: now_iso},
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "UNESTABLISHED",
                "verified_trust": False,
                "https": structure["https"],
                "note": "Website has not been independently established as trustworthy.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
            },
        }

    # 9. Positive independent trust evidence + CLEAN threat-intel + low ML risk -> TRUSTED
    if structure["has_positive_trust"]:
        return {
            "url": url,
            "classification": "TRUSTED",
            "reason": "Verified positive trust evidence, CLEAN threat-intelligence verdict, and low ML lexical risk.",
            "evidence_sources": [model_version, *[p["provider"] for p in clean_hits], *structure["trust_sources"]],
            "source_timestamps": {**source_timestamps, model_version: now_iso},
            "applicable_jurisdiction": loc,
            "model_version": model_version,
            "threat_intel_status": ti_status,
            "restriction_details": None,
            "expires_at": None,
            "trust_assessment": {
                "level": "TRUSTED",
                "verified_trust": True,
                "https": structure["https"],
                "sources": structure["trust_sources"],
                "note": "Independent trust evidence verified alongside CLEAN threat intelligence.",
            },
            "ml_risk": {
                "prediction": ml_pred,
                "risk_score": ml_risk,
                "confidence": ml_res.get("confidence"),
                "reasons": ml_res.get("reasons", []),
            },
        }

    # 10. CLEAN threat-intel + low ML risk, without independent trust evidence -> SAFE (not TRUSTED)
    return {
        "url": url,
        "classification": "SAFE",
        "reason": "No significant threat detected by configured threat-intelligence providers and low ML lexical risk.",
        "evidence_sources": [model_version, *[p["provider"] for p in clean_hits]],
        "source_timestamps": {**source_timestamps, model_version: now_iso},
        "applicable_jurisdiction": loc,
        "model_version": model_version,
        "threat_intel_status": ti_status,
        "restriction_details": None,
        "expires_at": None,
        "trust_assessment": {
            "level": "UNESTABLISHED",
            "verified_trust": False,
            "https": structure["https"],
            "note": "No significant threat detected; independent organizational trust is not established.",
        },
        "ml_risk": {
            "prediction": ml_pred,
            "risk_score": ml_risk,
            "confidence": ml_res.get("confidence"),
            "reasons": ml_res.get("reasons", []),
        },
    }


def verify_website(*args, **kwargs):
    return _with_labels(_verify_website_impl(*args, **kwargs))
