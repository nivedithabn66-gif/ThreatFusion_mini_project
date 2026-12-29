import React from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Cpu,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { isThreatPrediction } from '../context/ScanHistoryContext';

export function resolveStatusMeta(result) {
  const cls = String(result?.classification || result?.state || '').toUpperCase();
  const pred = String(result?.prediction || '').toUpperCase();

  if (cls === 'UNAVAILABLE' || pred === 'UNAVAILABLE') {
    return {
      key: 'UNAVAILABLE',
      badgeClass: 'badge-muted',
      color: 'var(--text-muted)',
      borderColor: 'var(--border-strong)',
      Icon: ShieldOff,
      toneLabel: 'UNAVAILABLE',
      subtitle: 'Classification service or module unavailable',
    };
  }
  if (cls === 'GOVERNMENT_RESTRICTED') {
    return {
      key: 'GOVERNMENT_RESTRICTED',
      badgeClass: 'badge-danger',
      color: 'var(--status-danger)',
      borderColor: 'color-mix(in srgb, var(--status-danger) 46%, transparent)',
      Icon: Ban,
      toneLabel: 'GOVERNMENT_RESTRICTED',
      subtitle: 'Subject to official restriction policy',
    };
  }
  if (cls === 'MALICIOUS' || (!cls && isThreatPrediction(pred))) {
    return {
      key: cls || pred || 'MALICIOUS',
      badgeClass: 'badge-danger',
      color: 'var(--status-danger)',
      borderColor: 'color-mix(in srgb, var(--status-danger) 46%, transparent)',
      Icon: ShieldAlert,
      toneLabel: cls || pred || 'MALICIOUS',
      subtitle: 'Confirmed threat indicators or custom blocklist match',
    };
  }
  if (cls === 'SUSPICIOUS') {
    return {
      key: 'SUSPICIOUS',
      badgeClass: 'badge-suspicious',
      color: 'var(--status-suspicious)',
      borderColor: 'color-mix(in srgb, var(--status-suspicious) 44%, transparent)',
      Icon: AlertTriangle,
      toneLabel: 'SUSPICIOUS',
      subtitle: 'Anomalous or cautionary signals detected',
    };
  }
  if (cls === 'UNVERIFIED' || (!cls && (pred === 'UNVERIFIED' || pred === 'UNKNOWN'))) {
    return {
      key: 'UNVERIFIED',
      badgeClass: 'badge-unverified',
      color: 'var(--status-unverified)',
      borderColor: 'color-mix(in srgb, var(--status-unverified) 44%, transparent)',
      Icon: HelpCircle,
      toneLabel: 'UNVERIFIED',
      subtitle: 'Insufficient corroborating intelligence to confirm verdict',
    };
  }
  if (cls === 'TRUSTED') {
    return {
      key: 'TRUSTED',
      badgeClass: 'badge-safe',
      color: 'var(--status-safe)',
      borderColor: 'color-mix(in srgb, var(--status-safe) 44%, transparent)',
      Icon: ShieldCheck,
      toneLabel: 'TRUSTED',
      subtitle: 'Verified low-risk verdict',
    };
  }
  return {
    key: cls || pred || 'SAFE',
    badgeClass: 'badge-safe',
    color: 'var(--status-safe)',
    borderColor: 'color-mix(in srgb, var(--status-safe) 40%, transparent)',
    Icon: CheckCircle2,
    toneLabel: cls || pred || 'SAFE',
    subtitle: 'Classified benign / legitimate by model',
  };
}

export default function ScanResultCard({
  result,
  error = '',
  timestamp,
  noMarginTop = false,
  emptyMessage = '',
}) {
  if (!result && error) {
    return (
      <div
        className="card"
        style={{
          marginTop: noMarginTop ? 0 : 20,
          borderColor: 'color-mix(in srgb, var(--status-danger) 40%, transparent)',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}
      >
        <div className="card-title" style={{ marginBottom: 4 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            <ShieldOff size={19} color="var(--status-danger)" />
            <span>Analysis Verdict</span>
          </span>
          <span className="badge badge-danger">UNAVAILABLE</span>
        </div>
        <div className="alert-error">
          <AlertTriangle size={16} style={{ flexShrink: 0 }} />
          <span>{error}</span>
        </div>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          ThreatFusion never converts failed or unreachable backend requests into SAFE predictions.
        </div>
      </div>
    );
  }

  if (!result) {
    return null;
  }

  const statusMeta = resolveStatusMeta(result);
  const StatusIcon = statusMeta.Icon;
  const threat = isThreatPrediction(result.prediction) || statusMeta.key === 'MALICIOUS' || statusMeta.key === 'GOVERNMENT_RESTRICTED';

  const hasNumericRisk =
    result.risk_score !== null &&
    result.risk_score !== undefined &&
    Number.isFinite(Number(result.risk_score));
  const clampedRisk = hasNumericRisk ? Math.min(100, Math.max(0, Number(result.risk_score))) : 0;

  const riskLabel = !hasNumericRisk
    ? 'NOT SCORED'
    : clampedRisk >= 75
    ? 'CRITICAL'
    : clampedRisk >= 50
    ? 'HIGH'
    : clampedRisk >= 25
    ? 'MEDIUM'
    : 'LOW';

  const barColor = !hasNumericRisk
    ? 'var(--text-muted)'
    : clampedRisk >= 75
    ? 'var(--status-danger)'
    : clampedRisk >= 50
    ? 'var(--status-suspicious)'
    : clampedRisk >= 25
    ? 'var(--accent-primary)'
    : 'var(--status-safe)';

  const hasConfidence =
    result.confidence !== null &&
    result.confidence !== undefined &&
    Number.isFinite(Number(result.confidence));
  const confidencePct = hasConfidence ? Math.min(100, Math.max(0, Number(result.confidence) * 100)) : 0;

  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - clampedRisk / 100);

  const primaryBadgeText = statusMeta.toneLabel;
  const rawPredUpper = String(result.prediction || '').toUpperCase();
  const showRawPred = rawPredUpper && rawPredUpper !== primaryBadgeText;

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      className="card"
      style={{
        marginTop: noMarginTop ? 0 : 20,
        borderColor: statusMeta.borderColor,
      }}
    >
      <div className="card-title" style={{ marginBottom: 14, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <StatusIcon size={18} color={statusMeta.color} />
          <div>
            <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--text-primary)', fontFamily: 'var(--font-display)', textTransform: 'uppercase', letterSpacing: '0.03em' }}>
              Analysis Verdict
            </div>
            <div style={{ fontSize: 11.5, fontWeight: 500, color: 'var(--text-muted)' }}>{statusMeta.subtitle}</div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {timestamp && (
            <span style={{ fontSize: 11.5, color: 'var(--text-muted)', display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              <Clock size={12} /> {new Date(timestamp).toLocaleTimeString()}
            </span>
          )}
          <span className={`badge ${statusMeta.badgeClass}`}>
            {primaryBadgeText}
          </span>
          {showRawPred && (
            <span className="badge badge-info mono-text">
              Model: {rawPredUpper}
            </span>
          )}
        </div>
      </div>

      <div className="tf-verdict-metrics" style={{ marginBottom: 18 }}>
        {/* SVG Risk Gauge + Scale Bar */}
        <div
          style={{
            padding: 14,
            borderRadius: 3,
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-color)',
            display: 'flex',
            alignItems: 'center',
            gap: 14,
          }}
        >
          <svg width="78" height="78" viewBox="0 0 84 84" style={{ flexShrink: 0 }} aria-hidden="true">
            <circle
              cx="42"
              cy="42"
              r={radius}
              fill="none"
              stroke="color-mix(in srgb, var(--text-muted) 22%, transparent)"
              strokeWidth="7"
            />
            <motion.circle
              cx="42"
              cy="42"
              r={radius}
              fill="none"
              stroke={barColor}
              strokeWidth="7"
              strokeLinecap="round"
              strokeDasharray={circumference}
              initial={{ strokeDashoffset: circumference }}
              animate={{ strokeDashoffset: hasNumericRisk ? dashOffset : circumference }}
              transition={{ duration: 0.5, ease: 'easeOut' }}
              transform="rotate(-90 42 42)"
            />
            <text
              x="42"
              y="46"
              textAnchor="middle"
              fill="var(--text-primary)"
              fontSize="14"
              fontWeight="800"
              className="tabular-nums"
            >
              {hasNumericRisk ? clampedRisk.toFixed(0) : '--'}
            </text>
          </svg>
          <div style={{ minWidth: 0, flex: 1 }}>
            <div className="kpi-label">Risk Score</div>
            <div className="kpi-value tabular-nums" style={{ fontSize: 18, color: barColor, marginTop: 2, whiteSpace: 'nowrap' }}>
              {hasNumericRisk ? (
                <>
                  {clampedRisk.toFixed(1)}
                  <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-muted)' }}> / 100</span>
                </>
              ) : (
                'NOT SCORED'
              )}
            </div>
            <div style={{ fontSize: 11, fontWeight: 700, color: barColor, marginTop: 2 }}>{riskLabel}</div>
          </div>
        </div>

        {/* Uncalibrated Model Output */}
        <div
          style={{
            padding: 14,
            borderRadius: 3,
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-color)',
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'center',
            gap: 6,
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
            <span className="kpi-label">Model Output</span>
            <span className="badge badge-muted" style={{ fontSize: 10 }}>Uncalibrated</span>
          </div>
          <div className="kpi-value tabular-nums" style={{ fontSize: 21 }}>
            {hasConfidence ? `${confidencePct.toFixed(2)}%` : 'N/A'}
          </div>
          <div style={{ height: 4, borderRadius: 2, background: 'color-mix(in srgb, var(--text-muted) 18%, transparent)', overflow: 'hidden' }}>
            <div
              style={{
                width: `${hasConfidence ? confidencePct : 0}%`,
                height: '100%',
                background: 'var(--accent-primary)',
                borderRadius: 2,
              }}
            />
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', lineHeight: 1.35 }}>
            Raw classifier output; not a calibrated real-world probability.
          </div>
        </div>

        {/* Telemetry & Policy Context */}
        <div
          style={{
            padding: 14,
            borderRadius: 3,
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-color)',
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'center',
            gap: 8,
          }}
        >
          <div className="kpi-label">Engine &amp; Policy Context</div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
            <span className="badge badge-info mono-text">
              <Cpu size={12} /> {result.model_version || 'policy-engine'}
            </span>
            {result.attack_type && (
              <span className={`badge ${threat ? 'badge-warn' : 'badge-safe'}`}>
                {result.attack_type}
              </span>
            )}
            {result.block_source && (
              <span className="badge badge-danger mono-text">
                {result.block_source}
              </span>
            )}
            {result.threat_intelligence?.status && (
              <span
                className={`badge ${
                  result.threat_intelligence.matched ? 'badge-danger' : 'badge-info'
                } mono-text`}
              >
                TI: {result.threat_intelligence.status}
              </span>
            )}
          </div>
        </div>
      </div>

      <div>
        <div className="label" style={{ marginBottom: 8 }}>
          Detection Reasons
        </div>
        {Array.isArray(result.reasons) && result.reasons.length > 0 ? (
          <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 7 }}>
            {result.reasons.map((r, i) => (
              <li
                key={i}
                style={{
                  fontSize: 13,
                  color: 'var(--text-secondary)',
                  padding: '9px 12px',
                  borderRadius: 3,
                  background: 'var(--bg-subtle)',
                  border: '1px solid var(--border-color)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 9,
                }}
              >
                <AlertTriangle
                  size={14}
                  color={threat || statusMeta.key === 'SUSPICIOUS' ? 'var(--status-warn)' : 'var(--accent-primary)'}
                  style={{ flexShrink: 0 }}
                />
                <span>{r}</span>
              </li>
            ))}
          </ul>
        ) : (
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>No additional reasons reported.</div>
        )}
      </div>
    </motion.div>
  );
}
