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
import { Activity, BarChart3, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';

const TOOLTIP_STYLE = {
  backgroundColor: 'var(--tooltip-bg)',
  color: 'var(--tooltip-text)',
  border: '1px solid var(--border-strong)',
  borderRadius: 3,
  boxShadow: 'var(--shadow-elevated)',
  fontSize: 12,
};

export default function AnalyticsPage() {
  const { history } = useScanHistory();

  if (history.length === 0) {
    return (
      <div
        className="card"
        style={{
          padding: '56px 24px',
          textAlign: 'center',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          gap: 10,
        }}
      >
        <BarChart3 size={22} color="var(--accent-text)" />
        <div style={{ fontSize: 15, fontWeight: 700, color: 'var(--text-primary)', fontFamily: 'var(--font-display)', textTransform: 'uppercase', letterSpacing: '0.03em' }}>
          No Recorded Analytics Data Yet
        </div>
        <div style={{ fontSize: 13, color: 'var(--text-muted)', maxWidth: 420, lineHeight: 1.55 }}>
          All analytics charts are generated strictly from actual scan responses. Run scans in URL, Email, or Network Detection to populate this view.
        </div>
      </div>
    );
  }

  const byModule = ['url', 'email', 'network'].map((mod) => ({
    module: mod.toUpperCase(),
    scans: history.filter((h) => h.module === mod).length,
  }));

  const safeCount = history.filter((h) => !h.isThreat).length;
  const threatCount = history.length - safeCount;
  const benignVsMalicious = [
    { name: 'Benign / Legitimate', value: safeCount, color: 'var(--status-safe)' },
    { name: 'Phishing / Attack', value: threatCount, color: 'var(--status-danger)' },
  ];

  const predCounts = {};
  history.forEach((h) => {
    const key = h.attackType && h.attackType !== 'BENIGN' ? h.attackType : h.prediction;
    predCounts[key] = (predCounts[key] || 0) + 1;
  });
  const threatDist = Object.entries(predCounts).map(([label, count]) => ({ label, count }));

  const timeBuckets = {};
  [...history].reverse().forEach((h) => {
    const d = new Date(h.timestamp);
    const key = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (!timeBuckets[key]) timeBuckets[key] = { time: key, total: 0, threats: 0 };
    timeBuckets[key].total += 1;
    if (h.isThreat) timeBuckets[key].threats += 1;
  });
  const timelineData = Object.values(timeBuckets);

  const threatRate = history.length > 0 ? ((threatCount / history.length) * 100).toFixed(1) : '0.0';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <BarChart3 size={18} color="var(--accent-text)" />
            Threat Detection Analytics
          </h1>
          <p className="page-subheading">
            Real-time statistical breakdown across URL, Email, and Network classifications in this session.
          </p>
        </div>
        <span className="badge badge-info mono-text">{history.length} Records</span>
      </div>

      <div className="grid-3">
        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Analyzed Session Records</span>
            <Activity size={15} color="var(--accent-text)" />
          </div>
          <div className="kpi-value">{history.length}</div>
          <div className="kpi-foot">Computed live from scan responses</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Safe Rate</span>
            <ShieldCheck size={15} color="var(--status-safe)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-safe)' }}>{safeCount}</div>
          <div className="kpi-foot">Legitimate or benign classifications</div>
        </div>
        <div className="card kpi-card">
          <div className="kpi-head">
            <span className="kpi-label">Detected Threat Rate</span>
            <ShieldAlert size={15} color="var(--status-danger)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-danger)' }}>{threatRate}%</div>
          <div className="kpi-foot">{threatCount} flagged scan(s)</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>Total Scans by Module</span>
            <span className="badge badge-info">Actual History</span>
          </div>
          <div style={{ width: '100%', height: 245 }}>
            <ResponsiveContainer>
              <BarChart data={byModule}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis dataKey="module" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} />
                <YAxis stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="scans" fill="var(--accent-primary)" radius={[2, 2, 0, 0]} animationBegin={0} animationDuration={350} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-title">
            <span>Benign vs. Malicious Predictions</span>
            <span className="badge badge-safe">Live Ratio</span>
          </div>
          <div style={{ width: '100%', height: 245 }}>
            <ResponsiveContainer>
              <PieChart>
                <Pie data={benignVsMalicious} dataKey="value" nameKey="name" innerRadius={54} outerRadius={84} paddingAngle={4} animationBegin={0} animationDuration={350}>
                  {benignVsMalicious.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">Threat &amp; Label Distribution</div>
          <div style={{ width: '100%', height: 245 }}>
            <ResponsiveContainer>
              <BarChart data={threatDist}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis dataKey="label" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} />
                <YAxis stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" fill="var(--accent-secondary)" radius={[2, 2, 0, 0]} animationDuration={450} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Scan Activity Over Time</div>
          <div style={{ width: '100%', height: 245 }}>
            <ResponsiveContainer>
              <AreaChart data={timelineData}>
                <defs>
                  <linearGradient id="analyticsTotalGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--accent-primary)" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="var(--accent-primary)" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="analyticsThreatGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--status-danger)" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="var(--status-danger)" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis dataKey="time" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} />
                <YAxis stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 12 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12 }} />
                <Area type="monotone" dataKey="total" stroke="var(--accent-primary)" strokeWidth={2} fill="url(#analyticsTotalGrad)" name="Total Scans" animationDuration={450} />
                <Area type="monotone" dataKey="threats" stroke="var(--status-danger)" strokeWidth={2} fill="url(#analyticsThreatGrad)" name="Threats" animationDuration={450} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}
