import React from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, CheckCircle2, Clock, Cpu, ShieldAlert } from 'lucide-react';
import { isThreatPrediction } from '../context/ScanHistoryContext';

export default function ScanResultCard({ result, timestamp, noMarginTop = false, emptyMessage = '' }) {
  if (!result) {
    if (!emptyMessage) return null;
    return (
      <div
        className="card"
        style={{
          marginTop: noMarginTop ? 0 : 20,
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'center',
          alignItems: 'center',
          textAlign: 'center',
          minHeight: 210,
          color: 'var(--text-muted)',
          gap: 8,
        }}
      >
        <ShieldAlert size={26} style={{ opacity: 0.55 }} />
        <div style={{ fontWeight: 700, fontSize: 14, color: 'var(--text-primary)' }}>Analysis Result</div>
        <div style={{ fontSize: 12.5, maxWidth: 300 }}>{emptyMessage}</div>
      </div>
    );
  }

  const threat = isThreatPrediction(result.prediction);
  const risk = Number(result.risk_score ?? 0);
  const riskLabel =
    risk >= 75 ? 'CRITICAL' : risk >= 50 ? 'HIGH' : risk >= 25 ? 'MEDIUM' : 'LOW';
  const barColor =
    risk >= 75
      ? 'var(--status-danger)'
      : risk >= 50
      ? 'var(--status-warn)'
      : risk >= 25
      ? 'var(--accent-primary)'
      : 'var(--status-safe)';

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.22 }}
      className="card"
      style={{
        marginTop: noMarginTop ? 0 : 20,
        borderColor: threat ? 'rgba(239, 68, 68, 0.42)' : 'rgba(16, 185, 129, 0.4)',
      }}
    >
      <div className="card-title" style={{ marginBottom: 16, flexWrap: 'wrap' }}>
        <span style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 15 }}>
          {threat ? (
            <ShieldAlert size={20} color="var(--status-danger)" />
          ) : (
            <CheckCircle2 size={20} color="var(--status-safe)" />
          )}
          Analysis Result
        </span>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {timestamp && (
            <span style={{ fontSize: 11.5, color: 'var(--text-muted)', display: 'inline-flex', alignItems: 'center', gap: 4 }}>
              <Clock size={12} /> {new Date(timestamp).toLocaleTimeString()}
            </span>
          )}
          <span className={`badge ${threat ? 'badge-danger' : 'badge-safe'}`}>
            {result.prediction}
          </span>
        </div>
      </div>

      <div className="grid-3" style={{ marginBottom: 18 }}>
        <div
          style={{
            padding: 14,
            borderRadius: 10,
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-color)',
          }}
        >
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Risk Score (0–100)</span>
            <span style={{ color: barColor, fontWeight: 700 }}>{riskLabel}</span>
          </div>
          <div className="kpi-value" style={{ fontSize: 24, color: barColor }}>
            {risk.toFixed(2)}
          </div>
          <div
            style={{
              height: 7,
              borderRadius: 999,
              background: 'rgba(148, 163, 184, 0.2)',
              marginTop: 8,
              overflow: 'hidden',
            }}
          >
            <motion.div
              initial={{ width: 0 }}
              animate={{ width: `${Math.min(100, Math.max(0, risk))}%` }}
              transition={{ duration: 0.45, ease: 'easeOut' }}
              style={{ height: '100%', background: barColor }}
            />
          </div>
        </div>

        <div
          style={{
            padding: 14,
            borderRadius: 10,
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-color)',
          }}
        >
          <div className="kpi-label">Model Score (Uncalibrated)</div>
          <div className="kpi-value" style={{ fontSize: 24 }}>
            {result.confidence !== null && result.confidence !== undefined
              ? `${(Number(result.confidence) * 100).toFixed(2)}%`
              : 'N/A'}
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
            Raw classifier score, not a calibrated probability
          </div>
        </div>

        <div
          style={{
            padding: 14,
            borderRadius: 10,
            background: 'var(--bg-subtle)',
            border: '1px solid var(--border-color)',
          }}
        >
          <div className="kpi-label">Model &amp; Classification</div>
          <div style={{ marginTop: 8, display: 'flex', flexWrap: 'wrap', gap: 6 }}>
            <span className="badge badge-info mono-text">
              <Cpu size={12} /> {result.model_version}
            </span>
            {result.attack_type && (
              <span className={`badge ${threat ? 'badge-warn' : 'badge-safe'}`}>
                {result.attack_type}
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
          <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 6 }}>
            {result.reasons.map((r, i) => (
              <li
                key={i}
                style={{
                  fontSize: 13,
                  color: 'var(--text-secondary)',
                  padding: '8px 12px',
                  borderRadius: 8,
                  background: 'var(--bg-subtle)',
                  border: '1px solid var(--border-color)',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                }}
              >
                <AlertTriangle size={13} color={threat ? 'var(--status-warn)' : 'var(--accent-primary)'} />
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
