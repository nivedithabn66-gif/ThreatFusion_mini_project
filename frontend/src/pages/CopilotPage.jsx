import { useEffect, useState } from 'react';
import { AlertCircle, Bot, Send, ShieldAlert, Sparkles } from 'lucide-react';
import { askCopilot, fetchIncidents } from '../services/api';

const SUGGESTED_QUESTIONS = [
  'Summarize current high-risk incidents and their shared indicators.',
  'What defensive steps should an analyst take for the latest phishing or URL incident?',
  'Which detection modules are currently reporting threats?',
];

export default function CopilotPage() {
  const [incidents, setIncidents] = useState([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState('');
  const [question, setQuestion] = useState('');
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchIncidents()
      .then((res) => setIncidents(res.incidents || []))
      .catch(() => {});
  }, []);

  const submitQuestion = async (promptText) => {
    const q = (promptText ?? question).trim();
    if (!q || loading) return;

    setError(null);
    setMessages((prev) => [...prev, { role: 'user', text: q }]);
    if (promptText == null) setQuestion('');
    setLoading(true);

    try {
      const res = await askCopilot(q, selectedIncidentId || null);
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: res.answer,
          mode: res.mode,
          references: res.grounded_references || [],
          recommendations: res.defensive_steps || [],
          disclaimer: res.disclaimer,
        },
      ]);
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Copilot request failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ maxWidth: 980, margin: '0 auto', display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h2 style={{ fontSize: 20, fontWeight: 800, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Bot size={20} color="var(--accent-primary)" />
            AI Security Copilot
          </h2>
          <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 4 }}>
            Grounded SOC assistant that queries recorded ThreatFusion incidents, indicators, and model outputs.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span className="label" style={{ marginBottom: 0 }}>Incident Context:</span>
          <select
            className="select"
            style={{ width: 'auto', padding: '7px 12px' }}
            value={selectedIncidentId}
            onChange={(e) => setSelectedIncidentId(e.target.value)}
          >
            <option value="">All Recent Incidents</option>
            {incidents.map((inc) => (
              <option key={inc.incident_id} value={inc.incident_id}>
                {inc.incident_id} ({inc.severity})
              </option>
            ))}
          </select>
        </div>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
        {SUGGESTED_QUESTIONS.map((q) => (
          <button
            key={q}
            type="button"
            className="btn btn-ghost btn-sm"
            disabled={loading}
            onClick={() => submitQuestion(q)}
          >
            <Sparkles size={13} color="var(--accent-primary)" />
            {q}
          </button>
        ))}
      </div>

      {error && (
        <div className="alert-error">
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}

      <div
        className="card"
        style={{
          minHeight: 360,
          maxHeight: 500,
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
        }}
      >
        {messages.length === 0 ? (
          <div style={{ margin: 'auto', textAlign: 'center', color: 'var(--text-muted)', fontSize: 13.5, padding: 36 }}>
            Ask a question about recorded incidents, correlated indicators, or recommended analyst triage actions.
          </div>
        ) : (
          messages.map((msg, idx) => (
            <div
              key={idx}
              style={{
                padding: '14px 16px',
                borderRadius: 12,
                border: '1px solid var(--border-color)',
                background: msg.role === 'user' ? 'var(--bg-subtle)' : 'var(--bg-primary)',
                alignSelf: msg.role === 'user' ? 'flex-end' : 'flex-start',
                maxWidth: '88%',
              }}
            >
              <div
                style={{
                  fontSize: 11,
                  fontWeight: 700,
                  textTransform: 'uppercase',
                  color: 'var(--accent-primary)',
                  marginBottom: 6,
                }}
              >
                {msg.role === 'user' ? 'Analyst' : `ThreatFusion Copilot (${msg.mode || 'grounded'})`}
              </div>
              <div style={{ fontSize: 13.5, lineHeight: 1.55, whiteSpace: 'pre-wrap' }}>
                {msg.text}
              </div>

              {msg.recommendations && msg.recommendations.length > 0 && (
                <div style={{ marginTop: 10, paddingTop: 10, borderTop: '1px solid var(--border-color)' }}>
                  <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 4 }}>Recommended Defensive Steps</div>
                  <ul style={{ paddingLeft: 18, fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                    {msg.recommendations.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
              )}

              {msg.references && msg.references.length > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
                  {msg.references.map((ref, i) => (
                    <span key={i} className="badge badge-info mono-text">{ref}</span>
                  ))}
                </div>
              )}

              {msg.disclaimer && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 8, fontSize: 11, color: 'var(--text-muted)' }}>
                  <ShieldAlert size={12} />
                  <span>{msg.disclaimer}</span>
                </div>
              )}
            </div>
          ))
        )}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          submitQuestion();
        }}
        style={{ display: 'flex', gap: 10 }}
      >
        <input
          type="text"
          className="input"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask ThreatFusion Copilot about an incident or indicator..."
        />
        <button type="submit" className="btn btn-primary" disabled={loading || !question.trim()}>
          <Send size={15} />
          {loading ? 'Thinking...' : 'Ask'}
        </button>
      </form>
    </div>
  );
}
