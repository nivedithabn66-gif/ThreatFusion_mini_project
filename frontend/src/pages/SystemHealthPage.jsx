import React from 'react';
import { Activity, AlertCircle, CheckCircle2, RefreshCw, Server } from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';

export default function SystemHealthPage() {
  const { health, refreshHealth } = useScanHistory();

  const overallBadge =
    health.status === 'healthy'
      ? 'badge-safe'
      : health.status === 'degraded'
      ? 'badge-warn'
      : 'badge-danger';

  return (
    <div style={{ maxWidth: 920, display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            <Server size={18} color="#3b82f6" />
            Unified Flask Backend Health (GET /api/health)
          </span>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <span className={`badge ${overallBadge}`}>{health.status.toUpperCase()}</span>
            <button className="btn btn-ghost btn-sm" onClick={refreshHealth}>
              <RefreshCw size={14} /> Refresh
            </button>
          </div>
        </div>

        {health.error && (
          <div className="alert-error" style={{ marginBottom: 14 }}>
            <AlertCircle size={16} />
            <span>{health.error}</span>
          </div>
        )}

        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Last checked: {health.lastChecked ? new Date(health.lastChecked).toLocaleString() : 'Pending'}
        </div>
      </div>

      <div className="grid-3">
        {[
          { key: 'url', title: 'URL Detection Model', endpoint: '/api/url/health' },
          { key: 'email', title: 'Email Detection Model', endpoint: '/api/email/health' },
          { key: 'network', title: 'Network Detection Model', endpoint: '/api/network/health' },
        ].map((mod) => {
          const info = health.modules?.[mod.key];
          const available = Boolean(info?.available);
          return (
            <div key={mod.key} className="card">
              <div className="card-title">
                <span>{mod.title}</span>
                {available ? (
                  <CheckCircle2 size={18} color="#10b981" />
                ) : (
                  <Activity size={18} color="#ef4444" />
                )}
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Status: </span>
                  <span className={`badge ${available ? 'badge-safe' : 'badge-danger'}`}>
                    {info?.status || 'unavailable'}
                  </span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Model Version: </span>
                  <span className="mono-text">{info?.model_version || 'N/A'}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Endpoint: </span>
                  <span className="mono-text">{mod.endpoint}</span>
                </div>
                {info?.error && (
                  <div style={{ fontSize: 12, color: '#fca5a5', marginTop: 4 }}>{info.error}</div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
