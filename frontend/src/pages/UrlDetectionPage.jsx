import React, { useState } from 'react';
import { AlertCircle, ClipboardPaste, Globe, Loader2, RotateCcw, Search } from 'lucide-react';
import ExplainableAIPanel from '../components/ExplainableAIPanel';
import ScanResultCard from '../components/ScanResultCard';
import { useScanHistory } from '../context/ScanHistoryContext';
import { useToast } from '../context/ToastContext';
import { explainUrl, scanUrl } from '../services/api';

export default function UrlDetectionPage() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [scannedAt, setScannedAt] = useState(null);
  const { recordScan } = useScanHistory();
  const { addToast } = useToast();

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setUrl(text.trim());
        addToast('Pasted URL from clipboard.', 'info', 2500);
      }
    } catch {
      addToast('Clipboard permission denied; please paste manually.', 'error');
    }
  };

  const handleClear = () => {
    setUrl('');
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

    const trimmed = url.trim();
    if (!trimmed) {
      setError('Please enter a URL to scan.');
      return;
    }
    if (/\s/.test(trimmed)) {
      setError('URL cannot contain spaces.');
      return;
    }

    setLoading(true);
    try {
      const [data, xai] = await Promise.all([
        scanUrl(trimmed),
        explainUrl(trimmed).catch(() => null),
      ]);
      setResult(data);
      setExplanation(xai);
      const entry = recordScan(data, trimmed);
      setScannedAt(entry.timestamp);
      addToast(`URL scan complete: ${data.prediction}`, data.prediction === 'PHISHING' ? 'error' : 'success');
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
            <Globe size={18} color="var(--accent-primary)" />
            Offline Lexical URL Phishing Scanner
          </span>
          <span className="badge badge-info">POST /api/url/scan</span>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 18 }}>
          Analyzes URL lexical structure, entropy, subdomain depth, and phishing token patterns completely offline without visiting the target site.
        </p>

        <form onSubmit={handleSubmit}>
          <label className="label" htmlFor="url-input">
            Target URL
          </label>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <input
              id="url-input"
              className="input mono"
              style={{ flex: 1, minWidth: 240 }}
              type="text"
              placeholder="https://example.com/login"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button type="button" className="btn btn-ghost" onClick={handlePaste} title="Paste from clipboard">
              <ClipboardPaste size={15} /> Paste
            </button>
            <button type="button" className="btn btn-ghost" onClick={handleClear} title="Clear input and result">
              <RotateCcw size={15} /> Clear
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <Loader2 size={16} className="spin" /> : <Search size={16} />}
              {loading ? 'Scanning...' : 'Scan URL'}
            </button>
          </div>
        </form>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 12 }}>
          <span style={{ fontSize: 12, color: 'var(--text-muted)', alignSelf: 'center' }}>Examples:</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setUrl('https://github.com/scikit-learn/scikit-learn')}
          >
            Legitimate GitHub URL
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setUrl('http://192.168.1.20/paypal-login-verify/secure/account.php')}
          >
            Suspicious IP Phishing URL
          </button>
        </div>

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
        emptyMessage="Enter a URL on the left and click Scan URL to view risk score, classification, and detection reasons."
      />
      </div>

      <ExplainableAIPanel explanation={explanation} />
    </div>
  );
}
