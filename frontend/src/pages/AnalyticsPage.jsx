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
import { BarChart3 } from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';

const TOOLTIP_STYLE = {
  backgroundColor: 'var(--tooltip-bg)',
  color: 'var(--tooltip-text)',
  border: '1px solid var(--border-color)',
  borderRadius: 10,
};

export default function AnalyticsPage() {
  const { history } = useScanHistory();

  if (history.length === 0) {
    return (
      <div className="card" style={{ padding: '44px 20px', textAlign: 'center' }}>
        <BarChart3 size={30} color="var(--text-muted)" style={{ marginBottom: 10 }} />
        <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 6 }}>No Recorded Analytics Data Yet</div>
        <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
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
    { name: 'Benign / Legitimate', value: safeCount, color: '#10b981' },
    { name: 'Phishing / Attack', value: threatCount, color: '#ef4444' },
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="grid-2">
        <div className="card">
          <div className="card-title">Total Scans by Module</div>
          <div style={{ width: '100%', height: 240 }}>
            <ResponsiveContainer>
              <BarChart data={byModule}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                <XAxis dataKey="module" stroke="var(--chart-axis)" fontSize={12} />
                <YAxis stroke="var(--chart-axis)" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="scans" fill="#2563eb" radius={[5, 5, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Benign vs. Malicious Predictions</div>
          <div style={{ width: '100%', height: 240 }}>
            <ResponsiveContainer>
              <PieChart>
                <Pie data={benignVsMalicious} dataKey="value" nameKey="name" innerRadius={52} outerRadius={82} paddingAngle={4}>
                  {benignVsMalicious.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">Threat &amp; Label Distribution</div>
          <div style={{ width: '100%', height: 240 }}>
            <ResponsiveContainer>
              <BarChart data={threatDist}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                <XAxis dataKey="label" stroke="var(--chart-axis)" fontSize={12} />
                <YAxis stroke="var(--chart-axis)" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" fill="#7c3aed" radius={[5, 5, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Scan Activity Over Time</div>
          <div style={{ width: '100%', height: 240 }}>
            <ResponsiveContainer>
              <AreaChart data={timelineData}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                <XAxis dataKey="time" stroke="var(--chart-axis)" fontSize={12} />
                <YAxis stroke="var(--chart-axis)" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend />
                <Area type="monotone" dataKey="total" stroke="#0891b2" fill="rgba(8, 145, 178, 0.2)" name="Total Scans" />
                <Area type="monotone" dataKey="threats" stroke="#ef4444" fill="rgba(239, 68, 68, 0.2)" name="Threats" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}
