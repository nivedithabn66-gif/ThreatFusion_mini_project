import React, { useState } from 'react';
import { Bot, MessageSquare, Send, ShieldAlert, Sparkles, X } from 'lucide-react';
import { askCopilot } from '../services/api';

const QUICK_PROMPTS = [
  'Summarize current high-risk incidents.',
  'What defensive steps should I take?',
  'Which modules detected threats?',
];

export default function CopilotWidget() {
  const [open, setOpen] = useState(false);
  const [question, setQuestion] = useState('');
  const [messages, setMessages] = useState([
    {
      role: 'assistant',
      text: 'Hi! I am the ThreatFusion SOC Copilot. Ask me about any scanned URL, email, network flow, or correlated incident.',
      mode: 'grounded',
    },
  ]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleSend = async (promptText) => {
    const q = (promptText ?? question).trim();
    if (!q || loading) return;

    setError('');
    setMessages((prev) => [...prev, { role: 'user', text: q }]);
    if (promptText == null) setQuestion('');
    setLoading(true);

    try {
      const res = await askCopilot(q, null);
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: res.answer,
          mode: res.mode,
          recommendations: res.suggested_steps || res.defensive_steps || [],
          disclaimer: res.ai_disclaimer || res.disclaimer,
        },
      ]);
    } catch (err) {
      setError(err.message || 'Copilot request failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        position: 'fixed',
        right: 18,
        bottom: 18,
        zIndex: 85,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'flex-end',
        gap: 12,
      }}
    >
      {open && (
        <div
          className="card"
          style={{
            width: 'min(390px, calc(100vw - 32px))',
            height: 490,
            padding: 0,
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden',
            background: 'var(--bg-card-solid)',
            borderColor: 'var(--border-strong)',
            boxShadow: 'var(--shadow-elevated)',
          }}
        >
          {/* Header */}
          <div
            style={{
              padding: '12px 14px',
              background: 'var(--bg-subtle)',
              borderBottom: '1px solid var(--border-color)',
              color: 'var(--text-primary)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span
                style={{
                  width: 26,
                  height: 26,
                  borderRadius: 2,
                  border: '1px solid var(--border-strong)',
                  background: 'var(--bg-card-solid)',
                  color: 'var(--accent-text)',
                  display: 'inline-flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                }}
              >
                <Bot size={15} />
              </span>
              <div>
                <div style={{ fontSize: 13, fontWeight: 700, fontFamily: 'var(--font-display)', letterSpacing: '0.03em', textTransform: 'uppercase' }}>
                  AI Security Copilot
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Grounded SOC Assistant</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label="Close Copilot"
              className="tf-icon-btn"
              style={{ width: 28, height: 28 }}
            >
              <X size={14} />
            </button>
          </div>

          {/* Quick prompts */}
          <div
            style={{
              padding: '8px 12px',
              borderBottom: '1px solid var(--border-color)',
              display: 'flex',
              gap: 6,
              overflowX: 'auto',
              background: 'var(--bg-subtle)',
            }}
          >
            {QUICK_PROMPTS.map((q) => (
              <button
                key={q}
                type="button"
                className="btn btn-ghost btn-sm"
                style={{ whiteSpace: 'nowrap', fontSize: 11, padding: '4px 9px' }}
                disabled={loading}
                onClick={() => handleSend(q)}
              >
                <Sparkles size={11} color="var(--accent-primary)" />
                {q}
              </button>
            ))}
          </div>

          {/* Messages */}
          <div
            style={{
              flex: 1,
              overflowY: 'auto',
              padding: 12,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            {messages.map((msg, idx) => (
              <div
                key={idx}
                style={{
                  padding: '10px 12px',
                  borderRadius: 3,
                  border: '1px solid var(--border-color)',
                  background: msg.role === 'user' ? 'var(--bg-subtle)' : 'var(--bg-primary)',
                  alignSelf: msg.role === 'user' ? 'flex-end' : 'flex-start',
                  maxWidth: '90%',
                  fontSize: 12.5,
                  lineHeight: 1.5,
                }}
              >
                <div style={{ whiteSpace: 'pre-wrap', color: 'var(--text-primary)' }}>{msg.text}</div>

                {msg.recommendations && msg.recommendations.length > 0 && (
                  <ul style={{ paddingLeft: 16, marginTop: 6, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                    {msg.recommendations.slice(0, 3).map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                )}

                {msg.disclaimer && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 5, marginTop: 6, fontSize: 10.5, color: 'var(--text-muted)' }}>
                    <ShieldAlert size={11} />
                    <span>{msg.disclaimer}</span>
                  </div>
                )}
              </div>
            ))}

            {error && (
              <div className="alert-error" style={{ fontSize: 12, padding: '8px 10px' }}>
                {error}
              </div>
            )}
          </div>

          {/* Input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSend();
            }}
            style={{
              padding: 10,
              borderTop: '1px solid var(--border-color)',
              display: 'flex',
              gap: 8,
              background: 'var(--bg-secondary)',
            }}
          >
            <input
              type="text"
              className="input"
              style={{ padding: '8px 11px', fontSize: 12.5 }}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask Copilot..."
            />
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={loading || !question.trim()}
              style={{ padding: '8px 12px' }}
            >
              <Send size={14} />
            </button>
          </form>
        </div>
      )}

      {/* Floating Launcher Button */}
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="btn btn-primary"
        style={{
          borderRadius: 3,
          padding: '9px 14px',
          fontSize: 12,
          letterSpacing: '0.04em',
          textTransform: 'uppercase',
          boxShadow: 'var(--shadow-elevated)',
        }}
      >
        {open ? <X size={15} /> : <MessageSquare size={15} />}
        <span>{open ? 'Close Copilot' : 'AI Copilot'}</span>
      </button>
    </div>
  );
}
