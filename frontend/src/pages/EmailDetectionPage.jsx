import React, { useMemo, useState } from 'react';
import { AlertCircle, Link2, Loader2, Lock, Mail, RotateCcw, Send } from 'lucide-react';
import ExplainableAIPanel from '../components/ExplainableAIPanel';
import ScanPipelineVisualizer from '../components/ScanPipelineVisualizer';
import ScanResultCard from '../components/ScanResultCard';
import { useScanHistory } from '../context/ScanHistoryContext';
import { useToast } from '../context/ToastContext';
import { explainEmail, scanEmail } from '../services/api';

export default function EmailDetectionPage() {
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [scannedAt, setScannedAt] = useState(null);
  const { recordScan } = useScanHistory();
  const { addToast } = useToast();

  // Client-side factual link extraction preview from user input (never fabricates ML verdict)
  const extractedLinks = useMemo(() => {
    const matches = `${subject}\n${body}`.match(/https?:\/\/[^\s<>"')]+/gi) || [];
    return [...new Set(matches)];
  }, [subject, body]);

  const handleClear = () => {
    setSubject('');
    setBody('');
    setError('');
    setResult(null);
    setExplanation(null);
    setScannedAt(null);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setResult(null);
    setExplanation(null);

    if (!subject.trim() && !body.trim()) {
      setError('Please provide an email subject or body to scan.');
      return;
    }

    setLoading(true);
    try {
      const payload = { subject: subject.trim(), body: body.trim() };
      const [data, xai] = await Promise.all([
        scanEmail(payload),
        explainEmail(payload).catch(() => null),
      ]);
      setResult(data);
      setExplanation(xai);
      const entry = recordScan(data);
      setScannedAt(entry.timestamp);
      addToast(`Email scan complete: ${data.prediction}`, data.prediction === 'PHISHING' ? 'error' : 'success');
    } catch (err) {
      setError(err.message);
      addToast(err.message, 'error');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <Mail size={18} color="var(--accent-text)" />
            Email Phishing Detection
          </h1>
          <p className="page-subheading">
            TF-IDF + Logistic Regression classification with local embedded URL discovery.
          </p>
        </div>
        <span className="badge badge-muted mono-text">POST /api/email/scan</span>
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Mail size={15} color="var(--accent-text)" />
            Phishing Email Content Analyzer
          </span>
          <span className="badge badge-muted mono-text">email_tfidf_lr_v1</span>
        </div>

        <div className="alert-info" style={{ marginBottom: 16 }}>
          <Lock size={15} />
          <span>Privacy notice: Submitted email subject and body are never stored in local scan history.</span>
        </div>

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div>
            <label className="label" htmlFor="email-subject">
              Email Subject
            </label>
            <input
              id="email-subject"
              className="input"
              type="text"
              placeholder="e.g., Weekly Project Sync Agenda"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
            />
          </div>

          <div>
            <label className="label" htmlFor="email-body">
              Email Body
            </label>
            <textarea
              id="email-body"
              className="textarea"
              rows={8}
              placeholder="Paste the email body text here..."
              value={body}
              onChange={(e) => setBody(e.target.value)}
            />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  setSubject('Weekly Project Sync');
                  setBody('Hi team, please review the attached agenda for Thursday morning sprint planning.');
                }}
              >
                Sample Legitimate Email
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  setSubject('Urgent: Verify Your Account Immediately');
                  setBody('Dear customer, your account has been suspended. Click https://verify-account-login.tk/auth to confirm your password.');
                }}
              >
                Sample Phishing Email
              </button>
            </div>

            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" className="btn btn-ghost" onClick={handleClear}>
                <RotateCcw size={15} /> Clear
              </button>
              <button type="submit" className="btn btn-primary" disabled={loading}>
                {loading ? <Loader2 size={16} className="spin" /> : <Send size={16} />}
                {loading ? 'Scanning...' : 'Scan Email'}
              </button>
            </div>
          </div>
        </form>

        {extractedLinks.length > 0 && (
          <div className="alert-info" style={{ marginTop: 14, justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
              <Link2 size={14} color="var(--accent-text)" />
              <strong>Extracted Input Links ({extractedLinks.length}):</strong>{' '}
              <span className="mono-text">{extractedLinks[0]}{extractedLinks.length > 1 ? ` (+${extractedLinks.length - 1})` : ''}</span>
            </span>
            <span className="badge badge-muted">Parsed locally</span>
          </div>
        )}

        {error && (
          <div className="alert-error" style={{ marginTop: 14 }}>
            <AlertCircle size={15} />
            <span>{error}</span>
          </div>
        )}
      </div>

      {loading ? (
        <ScanPipelineVisualizer
          mode="email"
          targetPreview={subject.trim() || body.trim().slice(0, 140)}
          extractedLinks={extractedLinks}
          endpoint="/api/email/scan"
        />
      ) : (
        (result || error) && (
          <ScanResultCard
            result={result}
            error={error}
            timestamp={scannedAt}
            noMarginTop
          />
        )
      )}

      <ExplainableAIPanel explanation={explanation} />
    </div>
  );
}
