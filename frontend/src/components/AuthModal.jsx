import React, { useState } from 'react';
import { KeyRound, ShieldCheck, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import ThreatFusionLogo from './ThreatFusionLogo';

export default function AuthModal() {
  const { modalOpen, closeAuthModal, login, authError, error: ctxError, authenticated } = useAuth();
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [localError, setLocalError] = useState(null);

  if (!modalOpen) return null;

  const displayError = localError || authError || ctxError;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLocalError(null);
    setSubmitting(true);
    try {
      await login(apiKeyInput);
      setApiKeyInput('');
    } catch (err) {
      setLocalError(err.message || 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={closeAuthModal} role="dialog" aria-modal="true" aria-label="Dashboard API Authentication">
      <div className="modal-card" style={{ maxWidth: 460, width: '92%' }} onClick={(e) => e.stopPropagation()}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
          <div className="card-title" style={{ display: 'flex', alignItems: 'center', gap: 9, margin: 0 }}>
            <ThreatFusionLogo size={24} />
            <span>ThreatFusion AI Sign In</span>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={closeAuthModal} aria-label="Close authentication modal">
            <X size={16} />
          </button>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 14, lineHeight: 1.5 }}>
          Enter the configured backend API key to establish an encrypted <strong>HttpOnly session cookie</strong> on this origin. Keys are never persisted in browser storage or client bundles.
        </p>

        {displayError && (
          <div
            role="alert"
            className="alert-error"
            style={{ marginBottom: 12, fontSize: 13 }}
          >
            {displayError}
          </div>
        )}

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13, fontWeight: 600 }}>
            <span>Backend API Key (X-API-Key)</span>
            <input
              id="dashboardApiKeyInput"
              type="password"
              className="input"
              autoComplete="off"
              value={apiKeyInput}
              onChange={(e) => setApiKeyInput(e.target.value)}
              placeholder="Enter THREATFUSION_API_KEY"
              disabled={submitting}
            />
          </label>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
            <button type="button" className="btn btn-ghost btn-sm" onClick={closeAuthModal} disabled={submitting}>
              Cancel
            </button>
            <button id="dashboardAuthSubmitBtn" type="submit" className="btn btn-primary btn-sm" disabled={submitting}>
              <ShieldCheck size={14} />
              <span>{submitting ? 'Verifying...' : authenticated ? 'Refresh Session' : 'Sign In'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
