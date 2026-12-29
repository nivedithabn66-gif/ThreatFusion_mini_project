import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { Activity, CheckCircle2, Globe, Link2, Loader2, Mail, Network, Radio, Sparkles } from 'lucide-react';

const STAGE_PIPELINES = {
  url: [
    'Validating & dispatching target URL to Flask API',
    'Extracting 37 offline lexical & entropy features',
    'Evaluating url_v2_lr risk score & XAI attribution',
  ],
  email: [
    'Normalizing subject & message body payload',
    'Parsing embedded URL tokens & phishing lexicons',
    'Evaluating TF-IDF + Logistic Regression classifier',
  ],
  network: [
    'Validating 32 CIC-IDS2017 flow metrics',
    'Scaling flow vector through feature pipeline',
    'Executing XGBoost intrusion & attack classifier',
  ],
  auto: [
    'Inferring payload structure (URL / Email / Flow)',
    'Routing to dedicated ML inference engine',
    'Generating risk verdict & telemetry correlation',
  ],
};

const MODE_ICON = {
  url: Globe,
  email: Mail,
  network: Network,
  auto: Sparkles,
};

const MODE_TITLE = {
  url: 'Active URL Lexical Scan',
  email: 'Active Email Content Inspection',
  network: 'Active Network Flow Analysis',
  auto: 'Universal Threat Router Active',
};

/**
 * Request-lifecycle-driven scanning visualizer.
 * Renders only while an API request is genuinely in-flight; stops immediately on completion or error.
 */
export default function ScanPipelineVisualizer({
  mode = 'url',
  targetPreview = '',
  extractedLinks = [],
  uploadPct = 0,
  endpoint = '/api/url/scan',
}) {
  const [elapsedMs, setElapsedMs] = useState(0);
  const steps = STAGE_PIPELINES[mode] || STAGE_PIPELINES.auto;
  const Icon = MODE_ICON[mode] || Activity;

  useEffect(() => {
    const started = performance.now();
    const id = window.setInterval(() => {
      setElapsedMs(Math.round(performance.now() - started));
    }, 100);
    return () => window.clearInterval(id);
  }, [mode, targetPreview]);

  // Step indicator rotates strictly as a live in-flight activity cue (never faking 100% done)
  const activeStepIdx = Math.min(steps.length - 1, Math.floor(elapsedMs / 550));

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -4 }}
      transition={{ duration: 0.18 }}
      className="card tf-scan-active-card"
      role="status"
      aria-live="polite"
      aria-label="Scan request in progress"
    >
      <div className="card-title" style={{ marginBottom: 14, flexWrap: 'wrap' }}>
        <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Icon size={16} color="var(--accent-text)" />
          <span>{MODE_TITLE[mode] || 'Scanning Payload'}</span>
        </span>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span className="badge badge-info mono-text">
            <Loader2 size={11} className="spin" /> IN-FLIGHT · {(elapsedMs / 1000).toFixed(1)}s
          </span>
        </div>
      </div>

      {/* Mode-Specific Live Telemetry Animation */}
      {mode === 'url' && (
        <div className="tf-beam-box" aria-hidden="true">
          <div className="tf-beam-strip" />
          <div className="tf-beam-content">
            <span className="tf-beam-label">TARGET</span>
            <code className="mono-text tf-beam-target">
              {targetPreview || 'Awaiting target response...'}
            </code>
          </div>
        </div>
      )}

      {mode === 'email' && (
        <div className="tf-email-scan-box">
          <div className="tf-beam-strip-y" aria-hidden="true" />
          <div className="tf-email-scan-meta">
            <span className="badge badge-info">Message Inspection Active</span>
            <span className="mono-text" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
              {extractedLinks.length} link(s) detected in input
            </span>
          </div>
          {targetPreview && (
            <div className="tf-email-snippet mono-text">{targetPreview}</div>
          )}
          {extractedLinks.length > 0 && (
            <div className="tf-link-pills">
              {extractedLinks.slice(0, 3).map((lnk, i) => (
                <span key={i} className="tf-link-chip mono-text">
                  <Link2 size={11} /> {lnk}
                </span>
              ))}
              {extractedLinks.length > 3 && (
                <span className="tf-link-chip mono-text">+{extractedLinks.length - 3} more</span>
              )}
            </div>
          )}
        </div>
      )}

      {mode === 'network' && (
        <div className="tf-packet-conduit">
          <div className="tf-conduit-node">
            <Radio size={14} color="var(--accent-primary)" />
            <span>Flow Matrix</span>
          </div>
          <div className="tf-conduit-track" aria-hidden="true">
            <span className="tf-packet-dot tf-packet-1" />
            <span className="tf-packet-dot tf-packet-2" />
            <span className="tf-packet-dot tf-packet-3" />
          </div>
          <div className="tf-conduit-node">
            <Network size={14} color="var(--accent-secondary)" />
            <span>XGBoost</span>
          </div>
          {uploadPct > 0 && (
            <div className="tf-conduit-pct mono-text">{uploadPct}%</div>
          )}
        </div>
      )}

      {mode === 'auto' && (
        <div className="tf-beam-box" aria-hidden="true">
          <div className="tf-beam-strip" />
          <div className="tf-beam-content">
            <span className="tf-beam-label">AUTO-ROUTER</span>
            <code className="mono-text tf-beam-target">
              {targetPreview || 'Detecting input vector & invoking ML classifier...'}
            </code>
          </div>
        </div>
      )}

      {/* Lifecycle Request Stages */}
      <div className="tf-stage-list">
        {steps.map((label, idx) => {
          const isCurrent = idx === activeStepIdx;
          const isPrior = idx < activeStepIdx;
          return (
            <div
              key={label}
              className={`tf-stage-row ${isCurrent ? 'current' : isPrior ? 'prior' : 'waiting'}`}
            >
              <span className="tf-stage-dot">
                {isPrior ? (
                  <CheckCircle2 size={14} color="var(--accent-primary)" />
                ) : isCurrent ? (
                  <Loader2 size={14} className="spin" color="var(--accent-primary)" />
                ) : (
                  <span className="tf-stage-circle" />
                )}
              </span>
              <span className="tf-stage-text">{label}</span>
            </div>
          );
        })}
      </div>

      <div className="tf-stage-footer mono-text">
        Awaiting live HTTP response from {endpoint} — no simulated result will be shown on failure.
      </div>
    </motion.div>
  );
}
