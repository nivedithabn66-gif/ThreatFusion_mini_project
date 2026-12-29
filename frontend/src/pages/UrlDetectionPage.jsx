import React, { useMemo, useState } from 'react';
import { AlertCircle, ClipboardPaste, Globe, Loader2, RotateCcw, Search } from 'lucide-react';
import ExplainableAIPanel from '../components/ExplainableAIPanel';
import ScanPipelineVisualizer from '../components/ScanPipelineVisualizer';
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

  const parsedPreview = useMemo(() => {
    const trimmed = url.trim();
    if (!trimmed) return null;
    try {
      const normalized = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
      const u = new URL(normalized);
      const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname);
      return {
        scheme: u.protocol.replace(':', '').toUpperCase(),
        host: u.hostname,
        isIp,
      };
    } catch {
      return null;
    }
  }, [url]);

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
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <Globe size={18} color="var(--accent-text)" />
            URL Phishing Detection
          </h1>
          <p className="page-subheading">
            Offline lexical inspection across 37 URL structure, entropy, and phishing keyword signals.
          </p>
        </div>
        <span className="badge badge-muted mono-text">POST /api/url/scan</span>
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Globe size={15} color="var(--accent-text)" />
            Target URL Scanner
          </span>
          <span className="badge badge-muted mono-text">url_v2_lr</span>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 14, lineHeight: 1.55 }}>
          Evaluates URL lexical structure completely offline without fetching, crawling, or resolving DNS for the submitted target.
        </p>

        <form onSubmit={handleSubmit}>
          <label className="label" htmlFor="url-input">
            Target URL
          </label>
          <input
            id="url-input"
            className="input mono"
            type="text"
            placeholder="https://example.com/login"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />

          {parsedPreview && (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
              <span className={`badge ${parsedPreview.scheme === 'HTTPS' ? 'badge-safe' : 'badge-warn'} mono-text`}>
                {parsedPreview.scheme}
              </span>
              <span className="badge badge-info mono-text">Host: {parsedPreview.host}</span>
              {parsedPreview.isIp && <span className="badge badge-danger mono-text">Raw IP Host</span>}
            </div>
          )}

          <div className="tf-scanner-actions">
            <div className="tf-btn-group">
              <button type="button" className="btn btn-ghost btn-sm" onClick={handlePaste} title="Paste from clipboard">
                <ClipboardPaste size={14} /> Paste
              </button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={handleClear} title="Clear input and result">
                <RotateCcw size={14} /> Clear
              </button>
            </div>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <Loader2 size={15} className="spin" /> : <Search size={15} />}
              {loading ? 'Scanning...' : 'Scan URL'}
            </button>
          </div>
        </form>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-color)' }}>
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
          <div className="alert-error" style={{ marginTop: 14 }}>
            <AlertCircle size={15} />
            <span>{error}</span>
          </div>
        )}
      </div>

      {loading ? (
        <ScanPipelineVisualizer
          mode="url"
          targetPreview={url.trim()}
          endpoint="/api/url/scan"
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
