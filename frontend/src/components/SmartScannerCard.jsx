import React, { useState } from 'react';
import { AlertCircle, CheckCircle2, Globe, Loader2, Mail, Network, Search, Sparkles } from 'lucide-react';
import { useScanHistory } from '../context/ScanHistoryContext';
import { useToast } from '../context/ToastContext';
import { scanAuto } from '../services/api';
import ExplainableAIPanel from './ExplainableAIPanel';
import ScanPipelineVisualizer from './ScanPipelineVisualizer';
import ScanResultCard from './ScanResultCard';

const TYPE_META = {
  url: { label: 'URL', icon: Globe, badge: 'badge-info' },
  email: { label: 'EMAIL', icon: Mail, badge: 'badge-safe' },
  network: { label: 'NETWORK', icon: Network, badge: 'badge-info' },
};

const SAMPLE_NETWORK_FLOW = {
  'Destination Port': 54865,
  'Flow Duration': 3,
  'Total Fwd Packets': 2,
  'Total Backward Packets': 0,
  'Total Length of Fwd Packets': 12,
  'Total Length of Bwd Packets': 0,
  'Fwd Packet Length Max': 6,
  'Fwd Packet Length Mean': 6,
  'Bwd Packet Length Max': 0,
  'Bwd Packet Length Min': 0,
  'Bwd Packet Length Mean': 0,
  'Bwd Packet Length Std': 0,
  'Flow IAT Std': 0,
  'Flow IAT Max': 3,
  'Fwd IAT Mean': 3,
  'Fwd IAT Max': 3,
  'Fwd IAT Min': 3,
  'Fwd Header Length': 40,
  'Bwd Header Length': 0,
  'Bwd Packets/s': 0,
  'Min Packet Length': 6,
  'Max Packet Length': 6,
  'Packet Length Mean': 6,
  'Packet Length Std': 0,
  'Packet Length Variance': 0,
  'PSH Flag Count': 0,
  'URG Flag Count': 0,
  'Average Packet Size': 9,
  'Subflow Fwd Bytes': 12,
  'Subflow Bwd Bytes': 0,
  'Init_Win_bytes_forward': 33,
  'Init_Win_bytes_backward': -1,
};

export default function SmartScannerCard() {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [autoResult, setAutoResult] = useState(null);
  const [scannedAt, setScannedAt] = useState(null);
  const { recordScan } = useScanHistory();
  const { addToast } = useToast();

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setAutoResult(null);
    const trimmed = input.trim();
    if (!trimmed) {
      setError('Paste a URL/link, email text, or network flow JSON to analyze.');
      return;
    }

    setLoading(true);
    try {
      const res = await scanAuto(trimmed);
      setAutoResult(res);
      const entry = recordScan(res.scan_result, res.detected_type === 'url' ? trimmed : `${res.detected_type.toUpperCase()} Auto-Scan`);
      setScannedAt(entry.timestamp);
      addToast(
        `Detected ${res.detected_type.toUpperCase()}: ${res.scan_result.prediction}`,
        ['PHISHING', 'ATTACK', 'MALICIOUS'].includes(res.scan_result.prediction) ? 'error' : 'success'
      );
    } catch (err) {
      setError(err.message || 'Auto-detection failed.');
      addToast(err.message || 'Auto-detection failed.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const meta = autoResult ? TYPE_META[autoResult.detected_type] || TYPE_META.url : null;
  const TypeIcon = meta?.icon || Globe;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="card-title" style={{ flexWrap: 'wrap', marginBottom: 10 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Sparkles size={15} color="var(--accent-text)" />
            Universal Threat Scanner
          </span>
          <span className="badge badge-muted mono-text">AUTO: URL · EMAIL · NETWORK</span>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginBottom: 12 }}>
          Paste any URL, email message, or CIC-IDS2017 network flow JSON. ThreatFusion classifies input type automatically, routes it to the matching ML model, and records the tested sample.
        </p>

        <form onSubmit={handleScan} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <textarea
            className="textarea mono"
            rows={3}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder='Paste a URL (https://...), email text, or network flow JSON ({"Destination Port": 80, ...})'
          />
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setInput('http://192.168.1.20/paypal-login-verify/secure/account.php')}
              >
                Sample URL
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() =>
                  setInput('Subject: Urgent Account Verification\nDear customer, your account has been suspended. Click https://login-verify.tk/auth to confirm your password.')
                }
              >
                Sample Email
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setInput(JSON.stringify(SAMPLE_NETWORK_FLOW))}
              >
                Sample Network JSON
              </button>
            </div>

            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <Loader2 size={15} className="spin" /> : <Search size={15} />}
              {loading ? 'Detecting & Scanning...' : 'Auto-Detect & Scan'}
            </button>
          </div>
        </form>

        {!loading && !error && !autoResult && (
          <div
            style={{
              marginTop: 12,
              paddingTop: 10,
              borderTop: '1px solid var(--border-color)',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 8,
              fontSize: 12,
              color: 'var(--text-muted)',
            }}
          >
            <span>Ready for live ML inspection · Zero cached overrides</span>
            <span className="mono-text">POST /api/scan/auto</span>
          </div>
        )}

        {error && (
          <div className="alert-error" style={{ marginTop: 12 }}>
            <AlertCircle size={15} />
            <span>{error}</span>
          </div>
        )}

        {autoResult && (
          <div className="alert-info" style={{ marginTop: 12, justifyContent: 'space-between', flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <TypeIcon size={15} color="var(--accent-text)" />
              <strong>Detected:</strong>
              <span className={`badge ${meta.badge}`}>{meta.label}</span>
              <span>{autoResult.detection_reason}</span>
            </div>
            <span className="badge badge-safe">
              <CheckCircle2 size={12} /> Saved ({autoResult.sample_id})
            </span>
          </div>
        )}
      </div>

      {loading && (
        <ScanPipelineVisualizer
          mode={input.trim().startsWith('{') ? 'network' : /^https?:\/\//i.test(input.trim()) ? 'url' : 'auto'}
          targetPreview={input.trim().slice(0, 120)}
          endpoint="/api/scan/auto"
        />
      )}

      {!loading && (autoResult?.scan_result || error) && (
        <ScanResultCard
          result={autoResult?.scan_result}
          error={error}
          timestamp={scannedAt}
          noMarginTop
        />
      )}

      <ExplainableAIPanel explanation={autoResult?.explanation} />
    </div>
  );
}
