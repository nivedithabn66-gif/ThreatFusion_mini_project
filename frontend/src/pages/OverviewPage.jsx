import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Clock,
  Globe,
  Mail,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import SmartScannerCard from '../components/SmartScannerCard';
import { useScanHistory } from '../context/ScanHistoryContext';

const TOOLTIP_STYLE = {
  backgroundColor: 'var(--tooltip-bg)',
  color: 'var(--tooltip-text)',
  border: '1px solid var(--border-color)',
  borderRadius: 10,
};

export default function OverviewPage({ onNavigate }) {
  const { history, health } = useScanHistory();

  const totalScans = history.length;
  const threatsDetected = history.filter((h) => h.isThreat).length;
  const safeInputs = totalScans - threatsDetected;
  const availableModules = Object.values(health.modules || {}).filter((m) => m?.available).length;
  const lastScanTs = history[0]?.timestamp ? new Date(history[0].timestamp).toLocaleTimeString() : 'None yet';

  const moduleBreakdown = ['url', 'email', 'network'].map((mod) => {
    const items = history.filter((h) => h.module === mod);
    const threatCount = items.filter((h) => h.isThreat).length;
    return {
      module: mod.toUpperCase(),
      Safe: items.length - threatCount,
      Threat: threatCount,
      total: items.length,
    };
  });

  const pieData = (mod) => {
    const row = moduleBreakdown.find((r) => r.module === mod);
    if (!row || row.total === 0) return [];
    return [
      { name: 'Safe', value: row.Safe, color: 'var(--status-safe)' },
      { name: 'Threat', value: row.Threat, color: 'var(--status-danger)' },
    ];
  };

  const timelineBuckets = {};
  [...history].reverse().forEach((h) => {
    const key = new Date(h.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (!timelineBuckets[key]) timelineBuckets[key] = { time: key, total: 0, threats: 0 };
    timelineBuckets[key].total += 1;
    if (h.isThreat) timelineBuckets[key].threats += 1;
  });
  const timelineData = Object.values(timelineBuckets);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Smart Auto-Detect Scanner */}
      <SmartScannerCard />

      {/* KPI Summary Cards */}
      <div className="grid-4">
        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Total Scans</span>
            <Activity size={16} color="var(--accent-primary)" />
          </div>
          <div className="kpi-value">{totalScans}</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: 5 }}>
            <Clock size={11} /> Last scan: {lastScanTs}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Threats Detected</span>
            <ShieldAlert size={16} color="var(--status-danger)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-danger)' }}>{threatsDetected}</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>PHISHING or ATTACK</div>
        </div>

        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Safe Inputs</span>
            <ShieldCheck size={16} color="var(--status-safe)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-safe)' }}>{safeInputs}</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>BENIGN or LEGITIMATE</div>
        </div>

        <div className="card">
          <div className="kpi-label" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>Active Detection Modules</span>
            <CheckCircle2 size={16} color="var(--accent-secondary)" />
          </div>
          <div className="kpi-value">{availableModules} / 3</div>
          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Verified via /api/health</div>
        </div>
      </div>

      {/* Quick-Access Scanning Cards */}
      <div className="grid-3">
        {[
          {
            id: 'url',
            title: 'URL Detection',
            desc: 'Offline lexical analysis for phishing URLs (url_v2_lr).',
            icon: Globe,
            color: 'var(--accent-primary)',
          },
          {
            id: 'email',
            title: 'Email Detection',
            desc: 'TF-IDF + Logistic Regression phishing email scanner.',
            icon: Mail,
            color: 'var(--accent-secondary)',
          },
          {
            id: 'network',
            title: 'Network Detection',
            desc: 'CIC-IDS2017 JSON flow & CSV intrusion analyzer.',
            icon: Network,
            color: 'var(--status-safe)',
          },
        ].map((q) => {
          const Icon = q.icon;
          return (
            <div
              key={q.id}
              className="card"
              style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 12 }}
            >
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 9, fontWeight: 700, fontSize: 14.5 }}>
                  <Icon size={18} color={q.color} />
                  <span>{q.title}</span>
                </div>
                <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginTop: 6, lineHeight: 1.5 }}>
                  {q.desc}
                </p>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                style={{ alignSelf: 'flex-start' }}
                onClick={() => onNavigate(q.id)}
              >
                Open Scanner <ArrowRight size={13} />
              </button>
            </div>
          );
        })}
      </div>

      {/* Charts */}
      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Benign vs. Malicious by Module</span>
            <span className="badge badge-info">Actual History</span>
          </div>
          {totalScans === 0 ? (
            <div style={{ padding: '44px 16px', textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
              No scans recorded yet. Run a URL, Email, or Network scan to populate live charts.
            </div>
          ) : (
            <div style={{ width: '100%', height: 240 }}>
              <ResponsiveContainer>
                <BarChart data={moduleBreakdown}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                  <XAxis dataKey="module" stroke="var(--chart-axis)" fontSize={12} />
                  <YAxis stroke="var(--chart-axis)" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend />
                  <Bar dataKey="Safe" fill="#10b981" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Threat" fill="#ef4444" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <span>Scan Activity Over Time</span>
            <span className="badge badge-violet">Session Timeline</span>
          </div>
          {timelineData.length === 0 ? (
            <div style={{ padding: '44px 16px', textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
              Timeline will populate as scans are executed.
            </div>
          ) : (
            <div style={{ width: '100%', height: 240 }}>
              <ResponsiveContainer>
                <AreaChart data={timelineData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                  <XAxis dataKey="time" stroke="var(--chart-axis)" fontSize={12} />
                  <YAxis stroke="var(--chart-axis)" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend />
                  <Area type="monotone" dataKey="total" stroke="#2563eb" fill="rgba(37, 99, 235, 0.18)" name="Total Scans" />
                  <Area type="monotone" dataKey="threats" stroke="#ef4444" fill="rgba(239, 68, 68, 0.18)" name="Threats" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Per-module Pie Distributions */}
      <div className="grid-3">
        {['URL', 'EMAIL', 'NETWORK'].map((mod) => {
          const data = pieData(mod);
          return (
            <div key={mod} className="card">
              <div className="card-title">
                <span>{mod} Threat Distribution</span>
              </div>
              {data.length === 0 ? (
                <div style={{ padding: '28px 10px', textAlign: 'center', color: 'var(--text-muted)', fontSize: 12.5 }}>
                  No {mod.toLowerCase()} scans recorded yet.
                </div>
              ) : (
                <div style={{ width: '100%', height: 170 }}>
                  <ResponsiveContainer>
                    <PieChart>
                      <Pie data={data} dataKey="value" nameKey="name" innerRadius={42} outerRadius={64} paddingAngle={3}>
                        {data.map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                      <Legend />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Recent Activity + Model Availability */}
      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Recent Scan Activity</span>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('history')}>
              View All
            </button>
          </div>
          {history.length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>No recent scans recorded.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Scan ID</th>
                    <th>Module</th>
                    <th>Prediction</th>
                    <th>Risk</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {history.slice(0, 5).map((item) => (
                    <tr key={item.id}>
                      <td className="mono-text">{item.id}</td>
                      <td style={{ textTransform: 'uppercase', fontWeight: 600 }}>{item.module}</td>
                      <td>
                        <span className={`badge ${item.isThreat ? 'badge-danger' : 'badge-safe'}`}>
                          {item.prediction}
                        </span>
                      </td>
                      <td>{item.riskScore.toFixed(2)}</td>
                      <td style={{ color: 'var(--text-secondary)' }}>
                        {new Date(item.timestamp).toLocaleTimeString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <span>Individual ML Model Health</span>
            <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('health')}>
              Details
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {['url', 'email', 'network'].map((mod) => {
              const info = health.modules?.[mod];
              const ok = Boolean(info?.available);
              return (
                <div
                  key={mod}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '11px 14px',
                    borderRadius: 10,
                    background: 'var(--bg-subtle)',
                    border: '1px solid var(--border-color)',
                  }}
                >
                  <div>
                    <div style={{ fontSize: 13.5, fontWeight: 600, textTransform: 'uppercase' }}>
                      {mod} Detection
                    </div>
                    <div className="mono-text" style={{ color: 'var(--text-muted)', marginTop: 2 }}>
                      {info?.model_version || 'Unavailable'}
                    </div>
                  </div>
                  <span className={`badge ${ok ? 'badge-safe' : 'badge-danger'}`}>
                    {ok ? 'Healthy' : 'Unavailable'}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
