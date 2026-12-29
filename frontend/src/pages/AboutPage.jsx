import React from 'react';
import { Info, Shield } from 'lucide-react';
import ThreatFusionLogo from '../components/ThreatFusionLogo';

export default function AboutPage() {
  return (
    <div style={{ maxWidth: 1080, display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <Info size={18} color="var(--accent-text)" />
            About ThreatFusion AI
          </h1>
          <p className="page-subheading">
            Multi-vector machine learning detection architecture, score semantics, and operational scope.
          </p>
        </div>
        <span className="badge badge-info">Multi-Vector Platform</span>
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <ThreatFusionLogo size={24} />
            Detection Pipeline Architecture
          </span>
          <span className="badge badge-safe">Unified Flask API</span>
        </div>
        <p style={{ fontSize: 13.5, color: 'var(--text-secondary)', lineHeight: 1.65 }}>
          ThreatFusion AI is an integrated multi-vector cybersecurity threat detection system combining three independently trained and validated Machine Learning pipelines behind a unified Flask API (`app.py`):
        </p>

        <div className="grid-3" style={{ marginTop: 18 }}>
          <div className="card kpi-card" style={{ padding: 15, background: 'var(--bg-subtle)' }}>
            <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 6 }}>URL Detection</div>
            <div className="mono-text" style={{ color: 'var(--accent-text)', marginBottom: 8 }}>url_v2_lr</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              37 offline lexical features with Regularized Logistic Regression trained on Mendeley + PhiUSIIL (683,074 unique URLs).
            </div>
          </div>

          <div className="card kpi-card" style={{ padding: 15, background: 'var(--bg-subtle)' }}>
            <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 6 }}>Email Detection</div>
            <div className="mono-text" style={{ color: 'var(--accent-text)', marginBottom: 8 }}>email_tfidf_lr_v1</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              TF-IDF unigrams + balanced Logistic Regression trained on Nazario phishing + Enron legitimate ham (17,024 emails).
            </div>
          </div>

          <div className="card kpi-card" style={{ padding: 15, background: 'var(--bg-subtle)' }}>
            <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 6 }}>Network Intrusion</div>
            <div className="mono-text" style={{ color: 'var(--status-safe)', marginBottom: 8 }}>network_xgb_v1</div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              32 selected CIC-IDS2017 flow features with Binary &amp; 9-class Multiclass XGBoost (2.498M cleaned records).
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Shield size={16} color="var(--accent-text)" />
            Score Semantics &amp; Scope Notice
          </span>
        </div>
        <ul style={{ paddingLeft: 18, color: 'var(--text-secondary)', fontSize: 13, lineHeight: 1.75 }}>
          <li><strong>Risk Score (0–100):</strong> Percentage-scaled uncalibrated classifier risk indicator.</li>
          <li><strong>Model Score (0–1):</strong> Raw uncalibrated classifier confidence, not a calibrated real-world probability of compromise.</li>
          <li><strong>Offline Scope:</strong> URL scanning never visits, crawls, or queries DNS/WHOIS for submitted URLs.</li>
        </ul>
      </div>
    </div>
  );
}
