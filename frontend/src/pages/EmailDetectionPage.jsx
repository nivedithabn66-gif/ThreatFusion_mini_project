import React, { useState } from 'react';
import { AlertCircle, Loader2, Lock, Mail, RotateCcw, Send } from 'lucide-react';
import ExplainableAIPanel from '../components/ExplainableAIPanel';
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
    <div>
      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            <Mail size={18} color="var(--accent-secondary)" />
            Phishing Email Content Analyzer
          </span>
          <span className="badge badge-violet">POST /api/email/scan</span>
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

        {error && (
          <div className="alert-error" style={{ marginTop: 16 }}>
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}
      </div>

      <ScanResultCard
        result={result}
        timestamp={scannedAt}
        noMarginTop
        emptyMessage="Paste an email subject or body on the left and click Scan Email to view phishing classification and reasons."
      />
      </div>

      <ExplainableAIPanel explanation={explanation} />
    </div>
  );
}
