import { useCallback, useEffect, useMemo, useState } from 'react';
import { io } from 'socket.io-client';
import { AlertCircle, Radio, RefreshCw, ShieldAlert } from 'lucide-react';
import { fetchEmailSecuritySummary, fetchIntelligenceOverview, fetchMonitoringFeed } from '../services/api';
import { useAuth } from '../context/AuthContext';

function deriveSeverity(evt) {
  if (evt.severity) return evt.severity;
  const r = Number(evt.risk_score ?? 0);
  if (r >= 80) return 'CRITICAL';
  if (r >= 55) return 'HIGH';
  if (r >= 30) return 'MEDIUM';
  return 'LOW';
}

const SEVERITY_BADGE = {
  CRITICAL: 'badge-danger',
  HIGH: 'badge-warn',
  MEDIUM: 'badge-info',
  LOW: 'badge-safe',
};

export default function LiveSocPage() {
  const { authenticated, authRequired } = useAuth();
  const [events, setEvents] = useState([]);
  const [overview, setOverview] = useState(null);
  const [emailSummary, setEmailSummary] = useState(null);
  const [moduleFilter, setModuleFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [connected, setConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadFeed = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [feedData, ovData, emailData] = await Promise.all([
        fetchMonitoringFeed(moduleFilter, severityFilter),
        fetchIntelligenceOverview().catch(() => null),
        fetchEmailSecuritySummary().catch(() => null),
      ]);
      setEvents(feedData.events || []);
      if (ovData) setOverview(ovData);
      if (emailData) setEmailSummary(emailData);
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Failed to load SOC monitoring feed.');
    } finally {
      setLoading(false);
    }
  }, [moduleFilter, severityFilter]);

  useEffect(() => {
    loadFeed();
  }, [loadFeed, authenticated]);

  useEffect(() => {
    if (authRequired && !authenticated) {
      setConnected(false);
      return undefined;
    }

    const socket = io('/', {
      path: '/socket.io',
      transports: ['websocket', 'polling'],
      withCredentials: true,
    });

    socket.on('connect', () => setConnected(true));
    socket.on('disconnect', () => setConnected(false));
    socket.on('connect_error', (err) => {
      setConnected(false);
      setError(err?.message ? `Live SOC stream connection error: ${err.message}` : 'Live SOC WebSocket authentication failed.');
    });

    socket.on('soc:new_scan', (payload) => {
      if (!payload) return;
      if (payload.module === 'email' || payload.module === 'email_extension') {
        fetchEmailSecuritySummary().then((d) => d && setEmailSummary(d)).catch(() => {});
      }
      if (moduleFilter !== 'all' && payload.module !== moduleFilter) return;
      const sev = deriveSeverity(payload);
      if (severityFilter !== 'all' && sev !== severityFilter) return;
      setEvents((prev) => [payload, ...prev].slice(0, 100));
    });

    socket.on('soc:incident_update', () => {
      loadFeed();
    });

    return () => {
      socket.disconnect();
    };
  }, [moduleFilter, severityFilter, loadFeed, authRequired, authenticated]);

  const threatCount = useMemo(
    () =>
      overview?.total_threats ??
      events.filter((e) => ['PHISHING', 'ATTACK', 'MALICIOUS'].includes(String(e.prediction).toUpperCase())).length,
    [overview, events]
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <Radio size={18} color="var(--accent-text)" />
            Real-Time SOC Monitoring
          </h1>
          <p className="page-subheading">
            Live WebSocket telemetry stream for incoming URL, Email, and Network scans.
          </p>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <span className={`badge ${connected ? 'badge-safe' : 'badge-warn'}`}>
            <span className="status-dot" style={{ background: connected ? 'var(--status-safe)' : 'var(--status-warn)' }} />
            {connected ? 'Socket Connected' : 'Polling / Reconnecting'}
          </span>

          <select
            className="select"
            style={{ width: 'auto', padding: '7px 12px' }}
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
          >
            <option value="all">All Modules</option>
            <option value="email">Email</option>
            <option value="url">URL</option>
            <option value="network">Network</option>
          </select>

          <select
            className="select"
            style={{ width: 'auto', padding: '7px 12px' }}
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="all">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <button type="button" className="btn btn-ghost btn-sm" onClick={loadFeed} disabled={loading}>
            <RefreshCw size={14} className={loading ? 'spin' : ''} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="alert-error">
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}

      {/* KPIs */}
      <div className="grid-3">
        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Total Logged Events</span>
            <Radio size={15} color="var(--accent-text)" />
          </div>
          <div className="kpi-value">{overview?.total_events ?? events.length}</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Active Incidents</span>
            <ShieldAlert size={15} color="var(--status-warn)" />
          </div>
          <div className="kpi-value">{overview?.active_incidents ?? overview?.total_incidents ?? 0}</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Threat Events</span>
            <ShieldAlert size={15} color="var(--status-danger)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-danger)' }}>{threatCount}</div>
        </div>
      </div>

      {emailSummary?.summary && (
        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
            <h2 style={{ margin: 0, fontSize: 15, fontWeight: 700 }}>Gmail &amp; Email Security Telemetry</h2>
            <span className="badge badge-info">Real-Time SocketIO Synced</span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: 10 }}>
            {[
              ['Emails Scanned', emailSummary.summary.total_emails_scanned],
              ['Genuine', emailSummary.summary.genuine_emails],
              ['Phishing', emailSummary.summary.phishing_emails],
              ['Spam', emailSummary.summary.spam_emails],
              ['Fraud Indicators', emailSummary.summary.fraud_indicators],
              ['Suspicious', emailSummary.summary.suspicious_emails],
              ['Moved to Spam', emailSummary.summary.moved_to_spam],
              ['Moved to Trash', emailSummary.summary.moved_to_trash],
              ['Unverified', emailSummary.summary.unverified_emails],
            ].map(([lbl, val]) => (
              <div key={lbl} style={{ padding: '8px 10px', borderRadius: 6, border: '1px solid var(--border-color)', background: 'var(--bg-card-solid)' }}>
                <div style={{ fontSize: 11, opacity: 0.75 }}>{lbl}</div>
                <div style={{ fontSize: 18, fontWeight: 700 }}>{val ?? 0}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Live Detection Stream */}
      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ShieldAlert size={16} color="var(--accent-text)" />
            Live Detection Stream ({events.length})
          </span>
          <span className="badge badge-muted mono-text">WebSocket /socket.io</span>
        </div>

        {events.length === 0 ? (
          <div style={{ padding: 36, textAlign: 'center', color: 'var(--text-muted)', fontSize: 13.5 }}>
            Waiting for detection events. Run any URL, Email, or Network scan to see live telemetry appear here.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Module</th>
                  <th>Prediction</th>
                  <th>Severity</th>
                  <th>Risk Score</th>
                  <th>Event / Incident</th>
                  <th>Model</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {events.map((evt, idx) => {
                  const sev = deriveSeverity(evt);
                  const predUpper = String(evt.prediction).toUpperCase();
                  const isThreat = ['PHISHING', 'ATTACK', 'MALICIOUS'].includes(predUpper);
                  const isWarn = ['SUSPICIOUS'].includes(predUpper);
                  const isUnv = ['UNVERIFIED'].includes(predUpper);
                  const predBadge = isThreat ? 'badge-danger' : isWarn ? 'badge-suspicious' : isUnv ? 'badge-unverified' : 'badge-safe';
                  const rawTs = evt.created_at || evt.timestamp;
                  const formattedTs = rawTs ? new Date(rawTs).toLocaleString() : '—';
                  return (
                    <tr key={evt.event_id || idx}>
                      <td>
                        <span className="badge badge-info" style={{ textTransform: 'uppercase' }}>
                          {evt.module}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${predBadge}`}>
                          {evt.prediction}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${SEVERITY_BADGE[sev] || 'badge-safe'}`}>{sev}</span>
                      </td>
                      <td style={{ fontWeight: 700 }}>{Number(evt.risk_score ?? 0).toFixed(2)}/100</td>
                      <td className="mono-text">
                        {evt.event_id} · {evt.incident_id || 'N/A'}
                      </td>
                      <td className="mono-text">{evt.model_version}</td>
                      <td style={{ fontSize: 12, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                        {formattedTs}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
