import React, { useState } from 'react';
import { AlertCircle, FileSpreadsheet, Loader2, Network, Play, RotateCcw, Upload, Wand2 } from 'lucide-react';
import ExplainableAIPanel from '../components/ExplainableAIPanel';
import ScanPipelineVisualizer from '../components/ScanPipelineVisualizer';
import ScanResultCard from '../components/ScanResultCard';
import { isThreatPrediction, useScanHistory } from '../context/ScanHistoryContext';
import { useToast } from '../context/ToastContext';
import { explainNetwork, scanNetworkCsv, scanNetworkJson } from '../services/api';

const SAMPLE_BENIGN_FLOW = {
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

export default function NetworkDetectionPage() {
  const [mode, setMode] = useState('json');
  const [jsonText, setJsonText] = useState('');
  const [csvFile, setCsvFile] = useState(null);
  const [dragOver, setDragOver] = useState(false);
  const [uploadPct, setUploadPct] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [scannedAt, setScannedAt] = useState(null);
  const { recordScan } = useScanHistory();
  const { addToast } = useToast();

  const handleFormatJson = () => {
    try {
      const parsed = JSON.parse(jsonText);
      setJsonText(JSON.stringify(parsed, null, 2));
      setError('');
    } catch (e) {
      setError(`Invalid JSON syntax: ${e.message}`);
    }
  };

  const handleClear = () => {
    setJsonText('');
    setCsvFile(null);
    setUploadPct(0);
    setError('');
    setResult(null);
    setExplanation(null);
    setScannedAt(null);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragOver(false);
    const f = e.dataTransfer.files?.[0];
    if (f) setCsvFile(f);
  };

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setResult(null);
    setExplanation(null);

    if (mode === 'json') {
      if (!jsonText.trim()) {
        setError('Please enter network flow JSON payload.');
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(jsonText);
      } catch (syntaxErr) {
        setError(`Invalid JSON syntax: ${syntaxErr.message}`);
        return;
      }
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        setError('JSON payload must be a feature dictionary object.');
        return;
      }

      setLoading(true);
      try {
        const [data, xai] = await Promise.all([
          scanNetworkJson(parsed),
          explainNetwork(parsed).catch(() => null),
        ]);
        setResult(data);
        setExplanation(xai);
        const entry = recordScan(data, 'JSON Flow');
        setScannedAt(entry.timestamp);
        addToast(`Network scan complete: ${data.prediction}`, data.prediction === 'ATTACK' ? 'error' : 'success');
      } catch (err) {
        setError(err.message);
        addToast(err.message, 'error');
      } finally {
        setLoading(false);
      }
    } else {
      if (!csvFile) {
        setError('Please select or drop a CIC-IDS2017-compatible .csv file.');
        return;
      }
      if (!csvFile.name.toLowerCase().endsWith('.csv')) {
        setError('Only .csv files are supported.');
        return;
      }

      setLoading(true);
      setUploadPct(0);
      try {
        const data = await scanNetworkCsv(csvFile, setUploadPct);
        setResult(data);
        const entry = recordScan(data, csvFile.name);
        setScannedAt(entry.timestamp);
        addToast(`CSV scan complete (${data.total_flows} flows)`, data.prediction === 'ATTACK' ? 'error' : 'success');
      } catch (err) {
        setError(err.message);
        addToast(err.message, 'error');
      } finally {
        setLoading(false);
      }
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <Network size={18} color="var(--accent-text)" />
            Network Intrusion Detection
          </h1>
          <p className="page-subheading">
            32-feature CIC-IDS2017 traffic analyzer supporting single JSON flows and batch CSV uploads.
          </p>
        </div>
        <span className="badge badge-muted mono-text">POST /api/network/scan</span>
      </div>

      <div className="card">
        <div className="card-title">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Network size={15} color="var(--accent-text)" />
            Network Flow &amp; CSV Analyzer
          </span>
          <span className="badge badge-muted mono-text">network_xgb_v1</span>
        </div>

        <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
          <button
            type="button"
            className={`btn btn-sm ${mode === 'json' ? 'btn-primary' : 'btn-ghost'}`}
            onClick={() => {
              setMode('json');
              setError('');
            }}
          >
            JSON Flow Input
          </button>
          <button
            type="button"
            className={`btn btn-sm ${mode === 'csv' ? 'btn-primary' : 'btn-ghost'}`}
            onClick={() => {
              setMode('csv');
              setError('');
            }}
          >
            CSV Batch Upload
          </button>
        </div>

        <form onSubmit={handleScan} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {mode === 'json' ? (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 7, flexWrap: 'wrap', gap: 8 }}>
                <label className="label" style={{ marginBottom: 0 }} htmlFor="net-json">
                  32-Feature Network Flow JSON
                </label>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={handleFormatJson}
                    disabled={!jsonText.trim()}
                  >
                    <Wand2 size={13} /> Format JSON
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setJsonText(JSON.stringify(SAMPLE_BENIGN_FLOW, null, 2))}
                  >
                    Load Sample Flow
                  </button>
                </div>
              </div>
              <textarea
                id="net-json"
                className="textarea mono"
                rows={11}
                placeholder='{"Destination Port": 80, "Flow Duration": ...}'
                value={jsonText}
                onChange={(e) => setJsonText(e.target.value)}
              />
            </div>
          ) : (
            <div>
              <label className="label" htmlFor="net-csv">
                CIC-IDS2017 CSV File (Drag &amp; drop or click, up to 10,000 rows)
              </label>
              <label
                htmlFor="net-csv"
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={handleDrop}
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  justifyContent: 'center',
                  padding: '28px 16px',
                  borderRadius: 3,
                  border: `1px dashed ${dragOver ? 'var(--accent-primary)' : 'var(--border-strong)'}`,
                  background: dragOver ? 'color-mix(in srgb, var(--accent-primary) 8%, transparent)' : 'var(--bg-subtle)',
                  cursor: 'pointer',
                  gap: 8,
                  transition: 'all 0.16s ease',
                }}
              >
                <Upload size={22} color="var(--accent-primary)" />
                <span style={{ fontSize: 13.5, fontWeight: 600 }}>
                  {csvFile ? `${csvFile.name} (${(csvFile.size / 1024).toFixed(1)} KB)` : 'Drag & drop a .csv file or click to browse'}
                </span>
                <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                  Must contain the 32 required CIC-IDS2017 flow features
                </span>
                <input
                  id="net-csv"
                  type="file"
                  accept=".csv"
                  style={{ display: 'none' }}
                  onChange={(e) => setCsvFile(e.target.files?.[0] || null)}
                />
              </label>
              {loading && uploadPct > 0 && (
                <div style={{ marginTop: 10 }}>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 4 }}>
                    Uploading CSV: {uploadPct}%
                  </div>
                  <div style={{ height: 5, borderRadius: 2, background: 'var(--bg-subtle)', overflow: 'hidden' }}>
                    <div style={{ width: `${uploadPct}%`, height: '100%', background: 'var(--accent-primary)' }} />
                  </div>
                </div>
              )}
            </div>
          )}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-ghost" onClick={handleClear}>
              <RotateCcw size={15} /> Clear
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <Loader2 size={16} className="spin" /> : <Play size={16} />}
              {loading ? 'Analyzing Traffic...' : 'Scan Network'}
            </button>
          </div>
        </form>

        {error && (
          <div className="alert-error" style={{ marginTop: 14 }}>
            <AlertCircle size={15} />
            <span>{error}</span>
          </div>
        )}
      </div>

      {loading ? (
        <ScanPipelineVisualizer
          mode="network"
          targetPreview={mode === 'csv' && csvFile ? csvFile.name : 'CIC-IDS2017 Flow JSON'}
          uploadPct={uploadPct}
          endpoint={mode === 'csv' ? '/api/network/scan-csv' : '/api/network/scan'}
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

      {result?.results && Array.isArray(result.results) && (
        <div className="card" style={{ marginTop: 18 }}>
          <div className="card-title">
            <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <FileSpreadsheet size={16} color="var(--accent-primary)" />
              Individual Flow Predictions ({result.results.length} flows)
            </span>
            <span className="badge badge-info">
              {result.benign_count} BENIGN · {result.attack_count} ATTACK
            </span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Prediction</th>
                  <th>Attack Type</th>
                  <th>Risk Score</th>
                  <th>Confidence</th>
                  <th>Model Version</th>
                </tr>
              </thead>
              <tbody>
                {result.results.slice(0, 100).map((row, idx) => {
                  const threat = isThreatPrediction(row.prediction);
                  return (
                    <tr key={idx}>
                      <td>{idx + 1}</td>
                      <td>
                        <span className={`badge ${threat ? 'badge-danger' : 'badge-safe'}`}>
                          {row.prediction}
                        </span>
                      </td>
                      <td>{row.attack_type || '—'}</td>
                      <td>{Number(row.risk_score ?? 0).toFixed(2)}</td>
                      <td>
                        {row.confidence !== null && row.confidence !== undefined
                          ? `${(Number(row.confidence) * 100).toFixed(2)}%`
                          : 'N/A'}
                      </td>
                      <td className="mono-text">{row.model_version}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
