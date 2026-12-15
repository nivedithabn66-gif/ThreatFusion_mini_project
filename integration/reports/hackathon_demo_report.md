# ThreatFusion AI — Hackathon Demonstration Investigation Report

- **Generated At**: 2026-12-15T13:25:47.379594+00:00
- **Notice**: All inputs in this demonstration are controlled synthetic test samples.

## 1. Detection Results
- **Email**: `PHISHING` (risk `98.05/100`, model `email_tfidf_lr_v1`)
- **URL**: `PHISHING` (risk `99.99/100`, model `url_v2_lr`)
- **Network**: `BENIGN` (risk `0.0/100`, model `network_xgb_v1`)

## 2. Threat Correlation & Incident
- **Correlated Events on `demo-phish-portal.tk`**: 2
- **Incident ID**: `INC-8D2B96DF`
- **Graph**: 65 nodes, 100 edges

## 3. AI Copilot Summary (`fallback_grounded_analyst`)
**Incident INC-8D2B96DF** (CRITICAL, risk score 100.0/100, status: OPEN): Correlated incident across 2 module(s) (2 event(s), 2 indicator(s)). Scoring: base_max_risk(99.99) + cross_channel_bonus(10.0) + repeat_threat_bonus(2.0) = 100.00 (capped at 100.0). Linked indicators: url:https://demo-phish-portal.tk/login, domain:demo-phish-portal.tk. Supporting evidence: Email scan classified as PHISHING (risk 98.0/100); Confirmed indicator match on domain 'demo-phish-portal.tk' between email (EVT-483A26DCE8) and url (EVT-F7B808BA98); Confirmed indicator match on url 'https://demo-phish-portal.tk/login' between email (EVT-483A26DCE8) and url (EVT-F7B808BA98).
