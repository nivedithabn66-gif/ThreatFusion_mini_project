import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Brain, Info } from 'lucide-react';

const TOOLTIP_STYLE = {
  backgroundColor: 'var(--tooltip-bg)',
  color: 'var(--tooltip-text)',
  border: '1px solid var(--border-strong)',
  borderRadius: 3,
  boxShadow: 'var(--shadow-elevated)',
  fontSize: 12,
};

export default function ExplainableAIPanel({ explanation }) {
  if (!explanation || !Array.isArray(explanation.top_features) || explanation.top_features.length === 0) {
    return null;
  }

  const chartData = explanation.top_features.slice(0, 10).map((f) => ({
    feature: f.feature.length > 22 ? `${f.feature.slice(0, 20)}..` : f.feature,
    fullName: f.feature,
    contribution: Number(f.contribution),
    value: f.value,
  }));

  return (
    <div className="card" style={{ marginTop: 18 }}>
      <div className="card-title" style={{ flexWrap: 'wrap' }}>
        <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Brain size={16} color="var(--accent-text)" />
          Explainable AI — Local Feature Contributions
        </span>
        <span className="badge badge-muted mono-text">{explanation.method}</span>
      </div>

      <div className="alert-info" style={{ marginBottom: 14 }}>
        <Info size={14} />
        <span>
          <strong>Scope:</strong> Individual prediction explanation ({explanation.model_version}).{' '}
          {explanation.uncertainty_note}
        </span>
      </div>

      <div className="grid-2">
        <div>
          <div className="label">Positive (Risk-Increasing) vs. Negative (Safe-Leaning) Contributions</div>
          <div style={{ width: '100%', height: 270 }}>
            <ResponsiveContainer>
              <BarChart data={chartData} layout="vertical" margin={{ left: 16, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" horizontal={false} />
                <XAxis type="number" stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 11 }} />
                <YAxis type="category" dataKey="feature" width={135} stroke="var(--chart-axis)" tick={{ fill: 'var(--chart-axis)', fontSize: 11 }} />
                <ReferenceLine x={0} stroke="var(--text-muted)" />
                <Tooltip
                  contentStyle={TOOLTIP_STYLE}
                  formatter={(val, _name, item) => [
                    `${Number(val).toFixed(4)} (obs: ${item.payload.value ?? 'N/A'})`,
                    item.payload.fullName,
                  ]}
                />
                <Bar dataKey="contribution" radius={[3, 3, 3, 3]} animationBegin={0} animationDuration={350}>
                  {chartData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.contribution >= 0 ? 'var(--status-danger)' : 'var(--status-safe)'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div>
          <div className="label">Top Global Model Weights (Separate from Local Prediction)</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Feature</th>
                  <th>Global Weight / Imp</th>
                </tr>
              </thead>
              <tbody>
                {(explanation.global_top_features || []).slice(0, 8).map((g, i) => (
                  <tr key={i}>
                    <td className="mono-text">{g.feature}</td>
                    <td className="mono-text">
                      {g.global_weight !== undefined ? g.global_weight : g.global_importance}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
