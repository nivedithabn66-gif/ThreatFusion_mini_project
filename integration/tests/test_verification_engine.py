"""Comprehensive regression suite for the 4-state, location-aware website verification engine."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.unified_api import create_unified_app
from integration.verification.decision_engine import verify_website
from integration.verification.intel_providers import GoogleSafeBrowsingProvider


# 100 diverse legitimate URLs across 9 categories (zero whitelists)
LEGITIMATE_100_URLS = [
    # Search (10)
    "https://www.google.com/", "https://www.bing.com/", "https://duckduckgo.com/",
    "https://search.yahoo.com/", "https://www.ecosia.org/", "https://www.startpage.com/",
    "https://www.qwant.com/", "https://www.baidu.com/", "https://www.ask.com/",
    "https://www.google.com/search?q=cybersecurity",
    # Auth & Identity (10)
    "https://github.com/login", "https://accounts.google.com/signin",
    "https://login.microsoftonline.com/", "https://gitlab.com/users/sign_in",
    "https://id.atlassian.com/login", "https://auth.docker.com/",
    "https://bitbucket.org/account/signin/", "https://www.linkedin.com/login",
    "https://stackoverflow.com/users/login", "https://pypi.org/account/login/",
    # Educational (12)
    "https://www.mit.edu/", "https://www.stanford.edu/", "https://www.harvard.edu/",
    "https://www.ox.ac.uk/", "https://www.cam.ac.uk/", "https://www.iitb.ac.in/",
    "https://www.iitm.ac.in/", "https://www.berkeley.edu/", "https://www.cmu.edu/",
    "https://www.ethz.ch/", "https://www.khanacademy.org/", "https://www.coursera.org/",
    # Banking & Finance (12)
    "https://www.chase.com/", "https://www.paypal.com/", "https://www.hdfcbank.com/",
    "https://www.sbi.co.in/", "https://www.icicibank.com/", "https://www.axisbank.com/",
    "https://www.bankofamerica.com/", "https://www.wellsfargo.com/", "https://www.citibank.com/",
    "https://www.visa.com/", "https://www.mastercard.com/", "https://stripe.com/",
    # Government (12)
    "https://www.usa.gov/", "https://www.india.gov.in/", "https://www.gov.uk/",
    "https://www.nasa.gov/", "https://www.nist.gov/", "https://www.cisa.gov/",
    "https://www.meity.gov.in/", "https://www.cert-in.org.in/", "https://www.rbi.org.in/",
    "https://www.europa.eu/", "https://www.canada.ca/", "https://www.australia.gov.au/",
    # Social & Communication (12)
    "https://web.whatsapp.com/", "https://www.instagram.com/", "https://www.linkedin.com/",
    "https://x.com/", "https://www.reddit.com/", "https://zoom.us/",
    "https://discord.com/", "https://mail.google.com/", "https://slack.com/",
    "https://signal.org/", "https://www.youtube.com/", "https://www.twitch.tv/",
    # E-commerce (10)
    "https://www.amazon.in/", "https://www.amazon.com/", "https://www.flipkart.com/",
    "https://www.ebay.com/", "https://www.walmart.com/", "https://www.target.com/",
    "https://www.etsy.com/", "https://www.shopify.com/", "https://www.myntra.com/",
    "https://www.bestbuy.com/",
    # Cloud & Developer Platforms (12)
    "https://console.aws.amazon.com/", "https://portal.azure.com/", "https://cloud.google.com/",
    "https://github.com/", "https://gitlab.com/", "https://stackoverflow.com/",
    "https://pypi.org/", "https://www.npmjs.com/", "https://hub.docker.com/",
    "https://vercel.com/", "https://www.cloudflare.com/", "https://www.digitalocean.com/",
    # Reference & Media (10)
    "https://www.wikipedia.org/", "https://docs.python.org/3/", "https://developer.mozilla.org/",
    "https://www.w3.org/", "https://www.ietf.org/", "https://arxiv.org/",
    "https://www.bbc.com/", "https://www.reuters.com/", "https://www.nytimes.com/",
    "https://www.nature.com/",
]


@pytest.fixture()
def verify_env(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc)
    future = (now + timedelta(days=30)).isoformat()
    past = (now - timedelta(days=1)).isoformat()

    gov_file = tmp_path / "gov_restrictions.json"
    gov_file.write_text(
        json.dumps(
            [
                {
                    "restriction_id": "IN-69A-001",
                    "country_code": "IN",
                    "authority": "MeitY (Section 69A IT Act)",
                    "legal_basis": "Section 69A IT Act 2000",
                    "order_reference": "IT-69A-DEMO-2026-01",
                    "scope": "domain",
                    "target": "restricted-domain-in.example",
                    "status": "active",
                    "effective_date": past,
                    "expires_at": future,
                },
                {
                    "restriction_id": "IN-URL-002",
                    "country_code": "IN",
                    "authority": "High Court Order",
                    "legal_basis": "Court Injunction",
                    "order_reference": "HC-DEMO-2026-02",
                    "scope": "url",
                    "target": "https://example-forum.org/restricted-thread",
                    "status": "active",
                    "effective_date": past,
                    "expires_at": future,
                },
                {
                    "restriction_id": "IN-EXP-003",
                    "country_code": "IN",
                    "authority": "MeitY",
                    "order_reference": "IT-69A-EXPIRED",
                    "scope": "domain",
                    "target": "expired-restriction.example",
                    "status": "active",
                    "effective_date": past,
                    "expires_at": past,
                },
            ]
        ),
        encoding="utf-8",
    )

    feed_file = tmp_path / "threat_intel_feed.json"
    feed_file.write_text(
        json.dumps(
            [
                {
                    "target": "https://phishing-fixture.example/login",
                    "scope": "url",
                    "verdict": "MALICIOUS",
                    "threat_type": "phishing",
                    "source": "phishtank_verified_fixture",
                    "reason": "Verified phishing fixture",
                    "retrieved_at": now.isoformat(),
                    "expires_at": future,
                },
                {
                    "target": "https://malware-fixture.example/payload.exe",
                    "scope": "url",
                    "verdict": "MALICIOUS",
                    "threat_type": "malware",
                    "source": "urlhaus_verified_fixture",
                    "reason": "Verified malware payload fixture",
                    "retrieved_at": now.isoformat(),
                    "expires_at": future,
                },
                {
                    "target": "https://expired-threat.example/old",
                    "scope": "url",
                    "verdict": "MALICIOUS",
                    "threat_type": "phishing",
                    "source": "expired_fixture",
                    "retrieved_at": past,
                    "expires_at": past,
                },
            ]
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("THREATFUSION_DB_PATH", str(tmp_path / "verify_test.db"))
    monkeypatch.setenv("THREATFUSION_GOV_RESTRICTIONS_PATH", str(gov_file))
    monkeypatch.setenv("THREATFUSION_THREAT_FEED_PATH", str(feed_file))

    app = create_unified_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_100_legitimate_urls_never_blocked(verify_env):
    assert len(LEGITIMATE_100_URLS) == 100
    for u in LEGITIMATE_100_URLS:
        r = verify_env.post("/api/url/verify", json={"url": u, "country_code": "IN"})
        assert r.status_code == 200
        d = r.get_json()
        assert d["classification"] in {"SAFE", "UNVERIFIED"}, f"False block on {u}: {d}"


def test_verified_malicious_and_ml_only_suspicion(verify_env):
    # Confirmed phishing & malware fixtures -> MALICIOUS
    r1 = verify_env.post("/api/url/verify", json={"url": "https://phishing-fixture.example/login", "country_code": "IN"})
    assert r1.get_json()["classification"] == "MALICIOUS"

    r2 = verify_env.post("/api/url/verify", json={"url": "https://malware-fixture.example/payload.exe", "country_code": "IN"})
    assert r2.get_json()["classification"] == "MALICIOUS"

    # High ML suspicion WITHOUT threat-intel confirmation -> UNVERIFIED (never MALICIOUS!)
    r_ml = verify_env.post("/api/url/verify", json={"url": "https://whatsapp-account-verification.example/login", "country_code": "IN"})
    d_ml = r_ml.get_json()
    assert d_ml["classification"] == "UNVERIFIED"
    assert d_ml["ml_risk"]["risk_score"] >= 70.0

    # Expired threat-intel record -> ignored
    r_exp = verify_env.post("/api/url/verify", json={"url": "https://expired-threat.example/old", "country_code": "IN"})
    assert r_exp.get_json()["classification"] != "MALICIOUS"


def test_government_restrictions_jurisdiction_and_scope(verify_env):
    # Domain restriction active in IN
    r_in = verify_env.post("/api/url/verify", json={"url": "https://sub.restricted-domain-in.example/page", "country_code": "IN"})
    d_in = r_in.get_json()
    assert d_in["classification"] == "GOVERNMENT_RESTRICTED"
    assert d_in["restriction_details"]["order_reference"] == "IT-69A-DEMO-2026-01"

    # Same domain NOT restricted in US or UNKNOWN
    assert verify_env.post("/api/url/verify", json={"url": "https://restricted-domain-in.example/", "country_code": "US"}).get_json()["classification"] != "GOVERNMENT_RESTRICTED"
    assert verify_env.post("/api/url/verify", json={"url": "https://restricted-domain-in.example/", "country_code": "UNKNOWN"}).get_json()["classification"] != "GOVERNMENT_RESTRICTED"

    # URL-level restriction blocks ONLY that URL, NOT parent domain
    assert verify_env.post("/api/url/verify", json={"url": "https://example-forum.org/restricted-thread", "country_code": "IN"}).get_json()["classification"] == "GOVERNMENT_RESTRICTED"
    assert verify_env.post("/api/url/verify", json={"url": "https://example-forum.org/", "country_code": "IN"}).get_json()["classification"] != "GOVERNMENT_RESTRICTED"

    # Expired restriction -> not restricted
    assert verify_env.post("/api/url/verify", json={"url": "https://expired-restriction.example/", "country_code": "IN"}).get_json()["classification"] != "GOVERNMENT_RESTRICTED"

    # VPN suppresses IP geolocation inference
    r_vpn = verify_env.post("/api/url/verify", json={"url": "https://restricted-domain-in.example/", "ip_country": "IN", "vpn_detected": True})
    assert r_vpn.get_json()["applicable_jurisdiction"]["country_code"] == "UNKNOWN"
    assert r_vpn.get_json()["classification"] != "GOVERNMENT_RESTRICTED"


def test_conflicting_and_unavailable_providers():
    fake_ml = lambda _u: {"prediction": "BENIGN", "risk_score": 10.0, "confidence": 0.9, "reasons": [], "model_version": "url_v3_lr"}

    class _MockProvider:
        def __init__(self, status, verdict):
            self._status = status
            self._verdict = verdict
            self.name = f"mock_{status}_{verdict}"

        def lookup(self, _u):
            return {"provider": self.name, "status": self._status, "verdict": self._verdict, "retrieved_at": "2026-12-15T00:00:00Z"}

    # Conflicting verdicts -> UNVERIFIED
    res_conflict = verify_website(
        "https://example.org/",
        ml_predictor=fake_ml,
        extra_providers=[_MockProvider("ok", "MALICIOUS"), _MockProvider("ok", "CLEAN")],
    )
    assert res_conflict["classification"] == "UNVERIFIED"

    # Provider outage -> UNVERIFIED
    res_outage = verify_website(
        "https://example.org/",
        ml_predictor=fake_ml,
        extra_providers=[_MockProvider("unavailable", "UNKNOWN")],
    )
    assert res_outage["classification"] == "UNVERIFIED"


def test_google_safe_browsing_v5_provider_mocked(monkeypatch):
    import urllib.error
    import urllib.request

    gsb = GoogleSafeBrowsingProvider()

    # 1. Unconfigured
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    assert gsb.is_configured() is False
    unconf = gsb.lookup("https://example.org/")
    assert unconf["status"] == "unconfigured"
    assert unconf["verdict"] == "UNKNOWN"

    # 2. Configured: verify v5 GET urls:search endpoint, threatTypes, and cacheDuration
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "super-secret-gsb-key")
    assert gsb.is_configured() is True
    captured = {}

    class _FakeResp:
        def __init__(self, payload_bytes):
            self._b = payload_bytes

        def read(self):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _mock_malicious(req, timeout=4.0):
        captured["url"] = req.full_url
        captured["method"] = req.get_method()
        return _FakeResp(
            json.dumps(
                {
                    "threats": [{"url": "https://bad.example/login", "threatTypes": ["SOCIAL_ENGINEERING", "MALWARE"]}],
                    "cacheDuration": "300s",
                }
            ).encode("utf-8")
        )

    monkeypatch.setattr(urllib.request, "urlopen", _mock_malicious)
    res_mal = gsb.lookup("https://bad.example/login")
    assert captured["method"] == "GET"
    assert captured["url"].startswith("https://safebrowsing.googleapis.com/v5/urls:search?")
    assert "urls=https%3A%2F%2Fbad.example%2Flogin" in captured["url"]
    assert "key=super-secret-gsb-key" in captured["url"]
    assert "alt=json" in captured["url"]
    assert res_mal["status"] == "ok"
    assert res_mal["verdict"] == "MALICIOUS"
    assert res_mal["threat_types"] == ["MALWARE", "SOCIAL_ENGINEERING"]
    assert res_mal["expires_at"] is not None

    # 3. Clean response with fractional cacheDuration
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout=4.0: _FakeResp(json.dumps({"threats": [], "cacheDuration": "3.500000000s"}).encode("utf-8")),
    )
    res_clean = gsb.lookup("https://example.org/")
    assert res_clean["status"] == "ok"
    assert res_clean["verdict"] == "CLEAN"
    assert res_clean["expires_at"] is not None

    # 4. Missing or malformed cacheDuration
    for bad_dur in (None, "invalid", "-10s"):
        monkeypatch.setattr(
            urllib.request,
            "urlopen",
            lambda req, timeout=4.0, d=bad_dur: _FakeResp(json.dumps({"threats": [], "cacheDuration": d}).encode("utf-8")),
        )
        r_bd = gsb.lookup("https://example.org/")
        assert r_bd["status"] == "ok"
        assert r_bd["expires_at"] is None

    # 5. Malformed JSON, timeout, HTTP error, and API key sanitization
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=4.0: _FakeResp(b"{not-json"))
    assert gsb.lookup("https://example.org/")["status"] == "unavailable"

    def _raise_http(req, timeout=4.0):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", _raise_http)
    r_http = gsb.lookup("https://example.org/")
    assert r_http["status"] == "unavailable"
    assert r_http["verdict"] == "UNKNOWN"
    assert "super-secret-gsb-key" not in r_http["detail"]

    def _raise_timeout(req, timeout=4.0):
        raise TimeoutError("timed out")

    monkeypatch.setattr(urllib.request, "urlopen", _raise_timeout)
    assert gsb.lookup("https://example.org/")["status"] == "unavailable"


def test_six_state_trust_and_false_safe_prevention(verify_env):
    """Verify TRUSTED, SAFE, SUSPICIOUS, MALICIOUS, GOVERNMENT_RESTRICTED, and UNVERIFIED separation."""
    low_ml = lambda _u: {"prediction": "BENIGN", "risk_score": 12.0, "confidence": 0.88, "reasons": [], "model_version": "url_v3_lr"}
    high_ml = lambda _u: {"prediction": "PHISHING", "risk_score": 88.0, "confidence": 0.88, "reasons": ["Suspicious tokens"], "model_version": "url_v3_lr"}

    class _CleanProvider:
        name = "mock_clean_ti"

        def lookup(self, _u):
            return {"provider": self.name, "status": "ok", "verdict": "CLEAN", "retrieved_at": "2026-12-15T00:00:00Z"}

    class _OutageProvider:
        name = "mock_outage_ti"

        def lookup(self, _u):
            return {"provider": self.name, "status": "unavailable", "verdict": "UNKNOWN", "retrieved_at": "2026-12-15T00:00:00Z"}

    # 1. Unknown / HITV / Castle with zero CLEAN threat-intel -> UNVERIFIED (never SAFE or TRUSTED!)
    for unknown_url in ("https://hitv.app/", "https://castleapp.com/", "https://unknown-site.example/"):
        r_unk = verify_env.post("/api/url/verify", json={"url": unknown_url, "country_code": "IN"})
        d_unk = r_unk.get_json()
        assert d_unk["classification"] == "UNVERIFIED", f"False SAFE on {unknown_url}: {d_unk}"
        assert d_unk["trust_assessment"]["verified_trust"] is False

    # 2. Suspicious streaming/APK fixture & high-risk TLD -> SUSPICIOUS
    for susp_url in (
        "https://hitv-stream.xyz/download.apk",
        "https://castle-free.top/stream-free",
        "https://xn--googl-fsa.example/login",
    ):
        res_susp = verify_website(susp_url, ml_predictor=low_ml, extra_providers=[_CleanProvider()])
        assert res_susp["classification"] == "SUSPICIOUS"
        assert res_susp["trust_assessment"]["level"] == "SUSPICIOUS"

    # 3. Trusted parent domain with untrusted multi-tenant subdomain -> SUSPICIOUS (never TRUSTED)
    res_sub = verify_website(
        "https://untrusted-phish.github.io/login",
        ml_predictor=low_ml,
        extra_providers=[_CleanProvider()],
        trust_evidence={"verified": True, "domain": "github.io", "sources": ["org_registry"]},
    )
    assert res_sub["classification"] == "SUSPICIOUS"
    assert res_sub["trust_assessment"]["verified_trust"] is False

    # 4. Low ML risk + CLEAN threat-intel WITHOUT trust evidence -> SAFE (not TRUSTED)
    res_safe = verify_website("https://neutral-clean.example/", ml_predictor=low_ml, extra_providers=[_CleanProvider()])
    assert res_safe["classification"] == "SAFE"
    assert res_safe["trust_assessment"]["verified_trust"] is False

    # 5. Low ML risk + CLEAN threat-intel + verified trust evidence -> TRUSTED
    res_trusted = verify_website(
        "https://www.google.com/",
        ml_predictor=low_ml,
        extra_providers=[_CleanProvider()],
        trust_evidence={"verified": True, "domain": "www.google.com", "sources": ["verified_org_registry"]},
    )
    assert res_trusted["classification"] == "TRUSTED"
    assert res_trusted["trust_assessment"]["verified_trust"] is True

    # 6. Low ML risk with suspicious independent evidence -> SUSPICIOUS
    res_ind = verify_website(
        "https://brand-lookalike.example/",
        ml_predictor=low_ml,
        extra_providers=[_CleanProvider()],
        independent_suspicious_evidence=["Brand impersonation reported by analyst"],
    )
    assert res_ind["classification"] == "SUSPICIOUS"

    # 7. High ML risk without corroborating evidence -> UNVERIFIED
    res_hi = verify_website("https://borderline.example/", ml_predictor=high_ml, extra_providers=[_CleanProvider()])
    assert res_hi["classification"] == "UNVERIFIED"

    # 8. Provider outage -> UNVERIFIED
    res_out = verify_website("https://www.google.com/", ml_predictor=low_ml, extra_providers=[_OutageProvider()])
    assert res_out["classification"] == "UNVERIFIED"

    # 9. Legitimate websites must never classify as MALICIOUS or GOVERNMENT_RESTRICTED
    for legit_u in (
        "https://www.youtube.com/",
        "https://youtube.com/",
        "https://www.google.com/",
        "https://www.microsoft.com/",
        "https://github.com/",
        "https://www.wikipedia.org/",
        "https://www.amazon.in/",
    ):
        r_legit = verify_env.post("/api/url/verify", json={"url": legit_u, "country_code": "IN"})
        assert r_legit.status_code == 200
        assert r_legit.get_json()["classification"] in {"SAFE", "UNVERIFIED", "TRUSTED"}
