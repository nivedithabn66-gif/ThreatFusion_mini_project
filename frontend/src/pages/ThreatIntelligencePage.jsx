import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  Link2,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ThumbsDown,
  ThumbsUp,
} from 'lucide-react';
import {
  correlateIndicator,
  fetchIncidentDetail,
  fetchIncidents,
  fetchIntelligenceOverview,
  fetchTestedData,
  labelTestedSample,
  submitIncidentFeedback,
  trainCandidateFromTested,
} from '../services/api';

const SEVERITY_BADGE = {
  CRITICAL: 'badge-danger',
  HIGH: 'badge-warn',
  MEDIUM: 'badge-info',
  LOW: 'badge-safe',
};

export default function ThreatIntelligencePage() {
  const [overview, setOverview] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [indicatorQuery, setIndicatorQuery] = useState('');
  const [correlateResult, setCorrelateResult] = useState(null);
  const [loading, setLoading] = useState(true);
  const [correlating, setCorrelating] = useState(false);
  const [feedbackNote, setFeedbackNote] = useState('');
  const [feedbackBusy, setFeedbackBusy] = useState(false);
  const [testedSamples, setTestedSamples] = useState([]);
  const [trainResult, setTrainResult] = useState(null);
  const [trainingBusy, setTrainingBusy] = useState(false);
  const [error, setError] = useState(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, inc, td] = await Promise.all([
        fetchIntelligenceOverview(),
        fetchIncidents(),
        fetchTestedData('all', 50).catch(() => ({ samples: [] })),
      ]);
      setOverview(ov);
      setTestedSamples(td.samples || []);
      const list = inc.incidents || [];
      setIncidents(list);
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].incident_id);
      }
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Failed to load threat intelligence.');
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  const handleLabelSample = async (sampleId, label) => {
    try {
      await labelTestedSample(sampleId, label);
      const td = await fetchTestedData('all', 50);
      setTestedSamples(td.samples || []);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleTrainCandidate = async (mod) => {
    setTrainingBusy(true);
    setError(null);
    setTrainResult(null);
    try {
      const res = await trainCandidateFromTested(mod, true);
      setTrainResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setTrainingBusy(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    if (!selectedId) {
      setSelectedDetail(null);
      return;
    }
    let active = true;
    fetchIncidentDetail(selectedId)
      .then((res) => {
        if (active) setSelectedDetail(res);
      })
      .catch(() => {
        if (active) setSelectedDetail(null);
      });
    return () => {
      active = false;
    };
  }, [selectedId]);

  const handleCorrelate = async (e) => {
    e.preventDefault();
    if (!indicatorQuery.trim()) return;
    setCorrelating(true);
    setError(null);
    try {
      const res = await correlateIndicator(indicatorQuery.trim());
      setCorrelateResult(res);
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Correlation lookup failed.');
    } finally {
      setCorrelating(false);
    }
  };

  const handleFeedback = async (verdict) => {
    if (!selectedId) return;
    setFeedbackBusy(true);
    try {
      await submitIncidentFeedback(selectedId, verdict, feedbackNote);
      setFeedbackNote('');
      const [detail, listRes] = await Promise.all([
        fetchIncidentDetail(selectedId),
        fetchIncidents(),
      ]);
      setSelectedDetail(detail);
      setIncidents(listRes.incidents || []);
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Failed to submit analyst feedback.');
    } finally {
      setFeedbackBusy(false);
    }
  };

  const highCriticalCount =
    (overview?.severity_distribution?.CRITICAL ?? 0) +
    (overview?.severity_distribution?.HIGH ?? 0);

  const evidenceList =
    selectedDetail?.evidence || selectedDetail?.incident?.evidence || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h2 style={{ fontSize: 20, fontWeight: 800, color: 'var(--text-primary)' }}>
            Unified Threat Intelligence Engine
          </h2>
          <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 4 }}>
            Evidence-based cross-module correlation across Email, URL, and Network intrusion telemetry.
          </p>
        </div>
        <button type="button" className="btn btn-ghost btn-sm" onClick={loadData} disabled={loading}>
          <RefreshCw size={14} className={loading ? 'spin' : ''} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="alert-error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid-4">
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="kpi-label">Total Events</span>
            <Shield size={16} color="var(--accent-primary)" />
          </div>
          <div className="kpi-value">{overview?.total_events ?? 0}</div>
        </div>
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="kpi-label">Correlated Incidents</span>
            <ShieldAlert size={16} color="var(--status-warn)" />
          </div>
          <div className="kpi-value">{overview?.total_incidents ?? 0}</div>
        </div>
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="kpi-label">High / Critical</span>
            <AlertTriangle size={16} color="var(--status-danger)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--status-danger)' }}>{highCriticalCount}</div>
        </div>
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="kpi-label">Tracked Indicators</span>
            <Link2 size={16} color="var(--accent-secondary)" />
          </div>
          <div className="kpi-value">{overview?.total_indicators ?? 0}</div>
        </div>
      </div>

      {/* Indicator Correlation Search */}
      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Search size={16} color="var(--accent-primary)" />
            Cross-Module Indicator Correlation Lookup
          </span>
          <span className="badge badge-info">POST /api/intelligence/correlate</span>
        </div>
        <form onSubmit={handleCorrelate} style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <input
            type="text"
            className="input mono"
            style={{ flex: 1, minWidth: 240 }}
            value={indicatorQuery}
            onChange={(e) => setIndicatorQuery(e.target.value)}
            placeholder="Enter URL, domain, IP, or indicator (e.g. login-verify.tk)"
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={correlating || !indicatorQuery.trim()}
          >
            <Search size={15} />
            {correlating ? 'Correlating...' : 'Correlate Indicator'}
          </button>
        </form>

        {correlateResult && (
          <div className="alert-info" style={{ marginTop: 14, justifyContent: 'space-between', flexWrap: 'wrap' }}>
            <div>
              <strong>Indicator:</strong> <span className="mono-text">{correlateResult.indicator}</span>
              {' · '}Matched Events: <strong>{correlateResult.matched_events?.length ?? correlateResult.count ?? 0}</strong>
              {' · '}Related Incidents:{' '}
              <strong>
                {new Set((correlateResult.matched_events || []).map((e) => e.incident_id).filter(Boolean)).size}
              </strong>
            </div>
            <span className="badge badge-violet">
              {(correlateResult.count ?? 0) >= 2
                ? 'CORRELATED'
                : (correlateResult.count ?? 0) === 1
                ? 'SINGLE_EVENT'
                : 'UNRELATED'}
            </span>
          </div>
        )}
      </div>

      {/* Master-Detail Incidents */}
      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
          <div
            style={{
              padding: '14px 18px',
              borderBottom: '1px solid var(--border-color)',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              fontWeight: 700,
              fontSize: 14,
            }}
          >
            <span>Unified Incidents ({incidents.length})</span>
            <span className="badge badge-info">SQLite Backed</span>
          </div>
          <div style={{ maxHeight: 520, overflowY: 'auto' }}>
            {incidents.length === 0 ? (
              <div style={{ padding: 28, textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
                No incidents recorded yet. Run scans in URL, Email, or Network Detection to populate incidents.
              </div>
            ) : (
              incidents.map((inc) => {
                const isSelected = inc.incident_id === selectedId;
                const badgeCls = SEVERITY_BADGE[inc.severity] || 'badge-safe';
                return (
                  <button
                    key={inc.incident_id}
                    type="button"
                    onClick={() => setSelectedId(inc.incident_id)}
                    style={{
                      width: '100%',
                      textAlign: 'left',
                      padding: '14px 18px',
                      border: 'none',
                      borderBottom: '1px solid var(--border-color)',
                      background: isSelected ? 'var(--bg-subtle)' : 'transparent',
                      cursor: 'pointer',
                      display: 'block',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <span className="mono-text" style={{ color: 'var(--accent-primary)', fontWeight: 700 }}>
                        {inc.incident_id}
                      </span>
                      <span className={`badge ${badgeCls}`}>
                        {inc.severity} ({inc.risk_score})
                      </span>
                    </div>
                    <div style={{ fontSize: 13.5, fontWeight: 600, color: 'var(--text-primary)', marginTop: 6 }}>
                      {inc.summary}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 6, display: 'flex', gap: 12 }}>
                      <span>Events: {inc.event_ids?.length ?? inc.event_count ?? 0}</span>
                      <span>Status: {inc.status || 'OPEN'}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {!selectedDetail?.incident ? (
            <div style={{ padding: 48, textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
              Select an incident to inspect its evidence, risk methodology, linked events, and analyst feedback.
            </div>
          ) : (
            <>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 12,
                  paddingBottom: 12,
                  borderBottom: '1px solid var(--border-color)',
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="mono-text" style={{ color: 'var(--accent-primary)', fontWeight: 700, fontSize: 14 }}>
                      {selectedDetail.incident.incident_id}
                    </span>
                    <span className={`badge ${SEVERITY_BADGE[selectedDetail.incident.severity] || 'badge-safe'}`}>
                      {selectedDetail.incident.severity}
                    </span>
                  </div>
                  <div style={{ fontSize: 14, fontWeight: 600, marginTop: 6 }}>
                    {selectedDetail.incident.summary}
                  </div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Incident Risk</div>
                  <div style={{ fontSize: 22, fontWeight: 800 }}>
                    {selectedDetail.incident.risk_score}/100
                  </div>
                </div>
              </div>

              <div className="alert-info">
                <div>
                  <strong>Risk Methodology: </strong>
                  {selectedDetail.incident.scoring_methodology ||
                    'Aggregates max module risk score with evidence-backed cross-module correlation and repeat-indicator bonuses.'}
                </div>
              </div>

              <div>
                <div className="label">Supporting Evidence ({evidenceList.length})</div>
                {evidenceList.length === 0 ? (
                  <p style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                    Single-event incident (no cross-module indicator overlap yet).
                  </p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {evidenceList.map((ev, idx) => (
                      <div
                        key={idx}
                        style={{
                          padding: '9px 12px',
                          borderRadius: 9,
                          background: 'var(--bg-subtle)',
                          border: '1px solid var(--border-color)',
                          fontSize: 12.5,
                        }}
                      >
                        {typeof ev === 'string' ? ev : `${ev.correlation_type || 'MATCH'}: ${ev.explanation}`}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <div className="label">Linked Detection Events ({selectedDetail.events?.length ?? 0})</div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Module</th>
                        <th>Prediction</th>
                        <th>Risk</th>
                        <th>Model</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(selectedDetail.events || []).map((evt) => (
                        <tr key={evt.event_id}>
                          <td style={{ textTransform: 'uppercase', fontWeight: 700 }}>{evt.module}</td>
                          <td>{evt.prediction}</td>
                          <td>{evt.risk_score}</td>
                          <td className="mono-text">{evt.model_version}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div style={{ paddingTop: 12, borderTop: '1px solid var(--border-color)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <span className="label" style={{ marginBottom: 0 }}>Analyst Feedback</span>
                  {selectedDetail.incident.analyst_verdict && (
                    <span className="badge badge-safe">
                      <CheckCircle2 size={12} /> {selectedDetail.incident.analyst_verdict}
                    </span>
                  )}
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <input
                    type="text"
                    className="input"
                    style={{ flex: 1, minWidth: 160 }}
                    value={feedbackNote}
                    onChange={(e) => setFeedbackNote(e.target.value)}
                    placeholder="Optional analyst note..."
                  />
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={feedbackBusy}
                    onClick={() => handleFeedback('TRUE_POSITIVE')}
                  >
                    <ThumbsUp size={13} /> Confirm Threat
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={feedbackBusy}
                    onClick={() => handleFeedback('FALSE_POSITIVE')}
                  >
                    <ThumbsDown size={13} /> False Positive
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={feedbackBusy}
                    onClick={() => handleFeedback('RESOLVED')}
                  >
                    <ShieldCheck size={13} /> Mark Resolved
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Saved Tested Data & Candidate Model Training */}
      <div className="card">
        <div className="card-title" style={{ flexWrap: 'wrap' }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Database size={16} color="var(--accent-primary)" />
            Saved Tested Data &amp; Feedback Candidate Training ({testedSamples.length})
          </span>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={trainingBusy}
              onClick={() => handleTrainCandidate('url')}
            >
              <Cpu size={13} /> Train URL Candidate
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={trainingBusy}
              onClick={() => handleTrainCandidate('email')}
            >
              <Cpu size={13} /> Train Email Candidate
            </button>
          </div>
        </div>

        <p style={{ fontSize: 12.5, color: 'var(--text-secondary)', marginBottom: 12 }}>
          Every URL, email, and network flow tested across ThreatFusion is saved in SQLite. You can verify labels and train a separate feedback candidate model without overwriting the frozen baseline models.
        </p>

        {trainResult && (
          <div className="alert-info" style={{ marginBottom: 12 }}>
            <CheckCircle2 size={15} color="var(--status-safe)" />
            <span>
              <strong>{trainResult.module.toUpperCase()} Candidate Trained:</strong>{' '}
              {trainResult.samples_used} samples (safe: {trainResult.class_counts?.safe}, threat: {trainResult.class_counts?.threat})
              {trainResult.cv_accuracy != null ? ` · CV Accuracy: ${(trainResult.cv_accuracy * 100).toFixed(1)}%` : ''}
              {' · '}Saved to <span className="mono-text">{trainResult.artifact_path}</span>
            </span>
          </div>
        )}

        {testedSamples.length === 0 ? (
          <div style={{ padding: 20, textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
            No tested samples saved yet. Scan any URL, email, or network flow to start collecting tested data.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Sample ID</th>
                  <th>Module</th>
                  <th>Input Preview</th>
                  <th>Model Prediction</th>
                  <th>Risk</th>
                  <th>Analyst Label</th>
                  <th>Verify Label</th>
                </tr>
              </thead>
              <tbody>
                {testedSamples.slice(0, 25).map((s) => (
                  <tr key={s.sample_id}>
                    <td className="mono-text">{s.sample_id}</td>
                    <td style={{ textTransform: 'uppercase', fontWeight: 700 }}>{s.module}</td>
                    <td className="mono-text" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {s.input_preview}
                    </td>
                    <td>{s.prediction}</td>
                    <td>{Number(s.risk_score ?? 0).toFixed(1)}</td>
                    <td>
                      {s.analyst_label ? (
                        <span className="badge badge-info">{s.analyst_label}</span>
                      ) : (
                        <span style={{ color: 'var(--text-muted)', fontSize: 12 }}>Unlabelled</span>
                      )}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => handleLabelSample(s.sample_id, s.module === 'email' ? 'LEGITIMATE' : 'BENIGN')}
                        >
                          Safe
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => handleLabelSample(s.sample_id, s.module === 'network' ? 'ATTACK' : 'PHISHING')}
                        >
                          Threat
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
