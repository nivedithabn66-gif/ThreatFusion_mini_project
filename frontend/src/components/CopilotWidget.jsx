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
        left: 22,
        bottom: 22,
        zIndex: 90,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'flex-start',
        gap: 12,
      }}
    >
      {open && (
        <div
          className="card"
          style={{
            width: 'min(390px, calc(100vw - 32px))',
            height: 500,
            padding: 0,
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden',
            background: 'var(--bg-card-solid)',
            boxShadow: '0 18px 48px rgba(15, 23, 42, 0.28)',
          }}
        >
          {/* Header */}
          <div
            style={{
              padding: '12px 16px',
              background: 'linear-gradient(135deg, var(--accent-primary), var(--accent-secondary))',
              color: '#ffffff',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
              <Bot size={19} />
              <div>
                <div style={{ fontSize: 13.5, fontWeight: 700 }}>AI Security Copilot</div>
                <div style={{ fontSize: 11, opacity: 0.88 }}>Grounded SOC Assistant</div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label="Close Copilot"
              style={{
                background: 'rgba(255,255,255,0.16)',
                border: 'none',
                color: '#ffffff',
                borderRadius: 8,
                width: 28,
                height: 28,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                cursor: 'pointer',
              }}
            >
              <X size={15} />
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
                  borderRadius: 10,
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
          borderRadius: 999,
          padding: '12px 18px',
          boxShadow: '0 10px 28px color-mix(in srgb, var(--accent-primary) 42%, transparent)',
        }}
      >
        {open ? <X size={18} /> : <MessageSquare size={18} />}
        <span>{open ? 'Close Copilot' : 'AI Copilot'}</span>
      </button>
    </div>
  );
}
