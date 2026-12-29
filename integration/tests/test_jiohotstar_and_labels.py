"""Regression tests: JioHotstar false-positive fix + consistent URL classification labels."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from integration.unified_api import create_unified_app
from integration.verification.decision_engine import verify_website


class _UnavailableProvider:
    name = "google_safe_browsing"
    def is_configured(self): return True
    def lookup(self, url): return {"provider": self.name, "status": "unavailable", "verdict": "UNKNOWN", "detail": "timeout", "retrieved_at": "2026-01-01T00:00:00Z"}


def _low_ml(url):
    # Ensure malicious_url_detection package imports resolve like the API does.
    import sys, os
    root = str(PROJECT_ROOT)
    md = os.path.join(root, 'malicious_url_detection')
    if md not in sys.path: sys.path.insert(0, md)
    if root not in sys.path: sys.path.insert(0, root)
    from malicious_url_detection.src.predict import predict_url
    return predict_url(url)


def test_jiohotstar_legitimate_urls_not_false_positive(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(tmp_path / "db.db"))
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("THREATFUSION_THREAT_FEED_PATH", raising=False)

    app = create_unified_app()
    app.config["TESTING"] = True
    c = app.test_client()

    legitimate = [
        "https://www.hotstar.com/in",
        "https://www.hotstar.com/",
        "https://hotstar.com/",
        "https://sports.hotstar.com/",
        "https://www.jiohotstar.com/",
        "https://jiohotstar.com/",
        "https://www.jiohotstar.com/movies",
        "https://www.jiocinema.com/",
    ]
    for url in legitimate:
        r = c.post("/api/url/verify", json={"url": url, "country_code": "IN"})
        assert r.status_code == 200
        d = r.get_json()
        assert d["classification"] in {"TRUSTED", "SAFE", "UNVERIFIED"}
        assert d["classification"] != "MALICIOUS"
        assert d["user_label"] in {"LEGITIMATE", "UNVERIFIED"}
        # Final decision must never be malicious for verified genuine JioHotstar/Hotstar domains.
        if "hotstar.com" in url or "jiohotstar.com" in url or "jiocinema.com" in url:
            assert d["classification"] == "TRUSTED"
            assert d["user_label"] == "LEGITIMATE"
            assert d["trust_assessment"]["verified_trust"] is True
        # ML raw prediction preserved
        assert "ml_risk" in d
        assert d["ml_risk"]["prediction"] in {"BENIGN", "UNCERTAIN", "PHISHING"}


def test_lookalike_hotstar_domains_not_trusted():
    cases = [
        ("https://jiohotstar-login.example.com/", {"SUSPICIOUS", "UNVERIFIED", "MALICIOUS"}),
        ("https://hotstar-phish.example.xyz/login", {"SUSPICIOUS", "MALICIOUS", "UNVERIFIED"}),
        ("https://hotstar.com.evil.example/", {"UNVERIFIED", "SUSPICIOUS", "MALICIOUS"}),
        ("https://myhotstar.com/", {"UNVERIFIED", "SUSPICIOUS", "SAFE", "MALICIOUS"}),
        ("https://example-hotstar.fake.com/", {"UNVERIFIED", "SUSPICIOUS", "MALICIOUS"}),
    ]
    for url, allowed in cases:
        r = verify_website(url, ml_predictor=_low_ml, user_country="IN")
        assert r["classification"] in allowed
        assert r["classification"] != "TRUSTED", f"lookalike was trusted: {url} {r}"
        assert r["trust_assessment"]["verified_trust"] is False


def test_scan_api_returns_user_facing_labels_and_preserves_ml(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(tmp_path / "db2.db"))
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("THREATFUSION_THREAT_FEED_PATH", raising=False)
    app = create_unified_app(); app.config["TESTING"]=True
    c = app.test_client()

    # Legitimate (verified trust registry)
    r = c.post('/api/url/scan', json={'url':'https://www.jiohotstar.com/'})
    assert r.status_code == 200
    d = r.get_json()
    assert d['module'] == 'url'
    assert d['user_label'] == 'LEGITIMATE'
    assert d['classification'] == 'TRUSTED'
    # Raw ML prediction preserved for backward compatibility/technical analysis.
    assert d['ml_prediction'] in {'BENIGN','UNCERTAIN','PHISHING'}
    assert d['prediction'] == d['ml_prediction']
    assert 'ml_confidence' in d
    assert d['model_version']

    # Confirmed malicious/structural suspicion case
    r2 = c.post('/api/url/scan', json={'url':'http://192.168.1.20/paypal-login-verify/secure/account.php'})
    d2 = r2.get_json()
    assert d2['user_label'] in {'NOT LEGITIMATE','SUSPICIOUS'}
    assert d2['classification'] in {'MALICIOUS','SUSPICIOUS'}
    assert d2['ml_prediction'] == 'PHISHING'
    assert d2['risk_score'] > 50


def test_provider_unavailable_does_not_mark_legitimate_as_malicious():
    def low(url):
        return {"prediction":"BENIGN","risk_score":5.0,"confidence":0.95,"reasons":["No strong phishing indicators detected"],"model_version":"url_v3_lr"}
    r = verify_website('https://www.jiohotstar.com/', ml_predictor=low, extra_providers=[_UnavailableProvider()])
    # Provider outage must never mark a genuine site as MALICIOUS/NOT LEGITIMATE.
    assert r['classification'] in {'TRUSTED','UNVERIFIED'}
    assert r['classification'] != 'MALICIOUS'
    assert r['user_label'] in {'LEGITIMATE','UNVERIFIED'}
