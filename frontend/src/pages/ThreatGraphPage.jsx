import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { AlertCircle, RefreshCw, Share2 } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { fetchThreatGraph } from '../services/api';

const NODE_COLORS = {
  incident: { bg: '#b91c1c', border: '#ef4444', text: '#ffffff' },
  email: { bg: '#1e293b', border: '#94a3b8', text: '#f8fafc' },
  url: { bg: '#0d7a3e', border: '#22ff66', text: '#ffffff' },
  network: { bg: '#0f766e', border: '#10b981', text: '#ffffff' },
  indicator: { bg: '#b45309', border: '#f59e0b', text: '#ffffff' },
};

export default function ThreatGraphPage() {
  const { theme } = useTheme();
  const isDark = theme.mode === 'dark';
  const [graphData, setGraphData] = useState({ nodes: [], edges: [], timeline: [] });
  const [moduleFilter, setModuleFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [selectedNode, setSelectedNode] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadGraph = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchThreatGraph(moduleFilter, severityFilter);
      setGraphData(data);
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Failed to load threat relationship graph.');
    } finally {
      setLoading(false);
    }
  }, [moduleFilter, severityFilter]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  const flowNodes = useMemo(() => {
    const raw = graphData.nodes || [];
    const cols = 4;
    return raw.map((n, idx) => {
      const palette = NODE_COLORS[n.type] || NODE_COLORS.indicator;
      const row = Math.floor(idx / cols);
      const col = idx % cols;
      return {
        id: n.id,
        position: { x: 40 + col * 260, y: 40 + row * 140 },
        data: { label: n.label, raw: n },
        style: {
          background: palette.bg,
          color: palette.text,
          border: `1.5px solid ${palette.border}`,
          borderRadius: '3px',
          padding: '8px 12px',
          fontSize: '12px',
          fontWeight: 600,
          width: 215,
          boxShadow: 'var(--shadow-card)',
        },
      };
    });
  }, [graphData.nodes]);

  const flowEdges = useMemo(() => {
    return (graphData.edges || []).map((e, idx) => ({
      id: e.id || `edge-${idx}`,
      source: e.source,
      target: e.target,
      label: e.label || '',
      animated: e.relationship === 'CONFIRMED_MATCH',
      markerEnd: { type: MarkerType.ArrowClosed },
      style: {
        stroke: e.relationship === 'CONFIRMED_MATCH' ? '#ef4444' : isDark ? '#94a3b8' : '#475569',
        strokeWidth: 2,
      },
      labelStyle: { fontSize: 10, fill: isDark ? '#cbd5e1' : '#334155', fontWeight: 600 },
      labelBgStyle: { fill: isDark ? '#0b0d11' : '#ffffff', fillOpacity: 0.9 },
    }));
  }, [graphData.edges, isDark]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <Share2 size={18} color="var(--accent-text)" />
            Interactive Threat Relationship Graph
          </h1>
          <p className="page-subheading">
            Visualizes evidence-backed connections between incidents, detection events, and shared indicators.
          </p>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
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

          <button type="button" className="btn btn-ghost btn-sm" onClick={loadGraph} disabled={loading}>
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

      <div className="card" style={{ padding: '10px 16px', display: 'flex', gap: 14, flexWrap: 'wrap', alignItems: 'center' }}>
        <span className="kpi-label">Node Legend:</span>
        {[
          { label: 'Incident', color: NODE_COLORS.incident.border },
          { label: 'Email', color: NODE_COLORS.email.border },
          { label: 'URL', color: NODE_COLORS.url.border },
          { label: 'Network', color: NODE_COLORS.network.border },
          { label: 'Indicator', color: NODE_COLORS.indicator.border },
        ].map((item) => (
          <span key={item.label} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, fontWeight: 600 }}>
            <span style={{ width: 9, height: 9, borderRadius: 2, background: item.color }} />
            <span>{item.label}</span>
          </span>
        ))}
      </div>

      <div className="graph-grid">
        <div className="card" style={{ padding: 0, height: 540, overflow: 'hidden' }}>
          {flowNodes.length === 0 ? (
            <div
              style={{
                height: '100%',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                padding: 24,
                textAlign: 'center',
                color: 'var(--text-muted)',
                fontSize: 13.5,
              }}
            >
              No graph nodes match the selected filters yet. Scan URLs, emails, or network flows to build the threat graph.
            </div>
          ) : (
            <ReactFlow
              nodes={flowNodes}
              edges={flowEdges}
              fitView
              onNodeClick={(_, node) => setSelectedNode(node.data?.raw || null)}
            >
              <Background
                gap={20}
                size={1}
                color={isDark ? 'rgba(148, 163, 184, 0.22)' : 'rgba(15, 23, 42, 0.14)'}
              />
              <Controls />
              <MiniMap
                maskColor={isDark ? 'rgba(5, 6, 8, 0.78)' : 'rgba(245, 244, 240, 0.78)'}
                style={{ backgroundColor: isDark ? '#0b0d11' : '#ffffff', border: '1px solid var(--border-color)' }}
              />
            </ReactFlow>
          )}
        </div>

        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div>
            <div className="card-title">Node Inspector</div>
            {!selectedNode ? (
              <p style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                Click any node in the graph to inspect its metadata, risk score, and type.
              </p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 12.5 }}>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Type: </span>
                  <span className="badge badge-info" style={{ textTransform: 'uppercase' }}>{selectedNode.type}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>ID: </span>
                  <span className="mono-text" style={{ color: 'var(--accent-primary)' }}>{selectedNode.id}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)' }}>Label: </span>
                  <strong>{selectedNode.label}</strong>
                </div>
                {selectedNode.metadata && (
                  <pre
                    className="mono-text"
                    style={{
                      padding: 10,
                      borderRadius: 3,
                      background: 'var(--bg-subtle)',
                      border: '1px solid var(--border-color)',
                      overflowX: 'auto',
                      fontSize: 11,
                    }}
                  >
                    {JSON.stringify(selectedNode.metadata, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </div>

          <div style={{ paddingTop: 12, borderTop: '1px solid var(--border-color)' }}>
            <div className="label">Recent Timeline</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 240, overflowY: 'auto' }}>
              {(graphData.timeline || []).length === 0 ? (
                <p style={{ fontSize: 12, color: 'var(--text-muted)' }}>No timeline events yet.</p>
              ) : (
                graphData.timeline.map((item, idx) => (
                  <div
                    key={idx}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 3,
                      background: 'var(--bg-subtle)',
                      border: '1px solid var(--border-color)',
                      fontSize: 12,
                    }}
                  >
                    <div style={{ fontWeight: 700 }}>{item.label || item.module}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{item.timestamp}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
