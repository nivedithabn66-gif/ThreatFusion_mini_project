import React, { useMemo, useState } from 'react';
import { ArrowUpDown, Download, History, Search, Trash2 } from 'lucide-react';
import ConfirmModal from '../components/ConfirmModal';
import { useScanHistory } from '../context/ScanHistoryContext';
import { useToast } from '../context/ToastContext';

export default function ScanHistoryPage() {
  const { history, clearHistory } = useScanHistory();
  const { addToast } = useToast();
  const [search, setSearch] = useState('');
  const [moduleFilter, setModuleFilter] = useState('all');
  const [predFilter, setPredFilter] = useState('all');
  const [sortOrder, setSortOrder] = useState('newest');
  const [confirmOpen, setConfirmOpen] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = history.filter((item) => {
      if (moduleFilter !== 'all' && item.module !== moduleFilter) return false;
      if (predFilter === 'threat' && !item.isThreat) return false;
      if (predFilter === 'safe' && item.isThreat) return false;
      if (q) {
        const hay = `${item.id} ${item.module} ${item.prediction} ${item.modelVersion} ${item.targetSummary || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    return sortOrder === 'oldest' ? [...list].reverse() : list;
  }, [history, moduleFilter, predFilter, search, sortOrder]);

  const handleExportCsv = () => {
    if (filtered.length === 0) return;
    const headers = ['Scan ID', 'Timestamp', 'Module', 'Prediction', 'Risk Score', 'Model Version'];
    const rows = filtered.map((r) => [
      r.id,
      r.timestamp,
      r.module,
      r.prediction,
      r.riskScore.toFixed(2),
      r.modelVersion,
    ]);
    const csv = [headers, ...rows].map((row) => row.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threatfusion_scan_history_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    addToast(`Exported ${filtered.length} scan record(s) to CSV.`, 'success');
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="page-header-row">
        <div>
          <h1 className="page-heading">
            <History size={18} color="var(--accent-text)" />
            Local Scan History Ledger
          </h1>
          <p className="page-subheading">
            Search, filter, and export locally recorded detection verdicts. Email bodies are redacted automatically.
          </p>
        </div>
        <span className="badge badge-info mono-text">{filtered.length} Shown</span>
      </div>

      <div className="card">
        <div className="card-title" style={{ flexWrap: 'wrap', gap: 12 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <History size={18} color="var(--accent-text)" />
            Scan Records ({filtered.length})
          </span>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <div style={{ position: 'relative', width: 200 }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 11, color: 'var(--text-muted)' }} />
            <input
              className="input"
              style={{ padding: '7px 10px 7px 30px', fontSize: 12.5 }}
              placeholder="Search ID, label, version..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <select
            className="select"
            style={{ width: 130, padding: '7px 10px', fontSize: 12.5 }}
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            aria-label="Filter by module"
          >
            <option value="all">All Modules</option>
            <option value="url">URL</option>
            <option value="email">Email</option>
            <option value="network">Network</option>
          </select>

          <select
            className="select"
            style={{ width: 140, padding: '7px 10px', fontSize: 12.5 }}
            value={predFilter}
            onChange={(e) => setPredFilter(e.target.value)}
            aria-label="Filter by prediction"
          >
            <option value="all">All Predictions</option>
            <option value="safe">Safe Only</option>
            <option value="threat">Threats Only</option>
          </select>

          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setSortOrder((s) => (s === 'newest' ? 'oldest' : 'newest'))}
          >
            <ArrowUpDown size={13} /> {sortOrder === 'newest' ? 'Newest' : 'Oldest'}
          </button>

          {filtered.length > 0 && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={handleExportCsv}>
              <Download size={13} /> Export CSV
            </button>
          )}

          {history.length > 0 && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirmOpen(true)}>
              <Trash2 size={13} /> Clear
            </button>
          )}
        </div>
      </div>

      <p style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 14 }}>
        Email contents are redacted and never persisted to browser storage.
      </p>

      {filtered.length === 0 ? (
        <div style={{ padding: '32px 12px', textAlign: 'center', color: 'var(--text-muted)', fontSize: 13 }}>
          No matching scan records found.
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Scan ID</th>
                <th>Timestamp</th>
                <th>Module</th>
                <th>Target</th>
                <th>Prediction</th>
                <th>Risk Score</th>
                <th>Model Version</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => (
                <tr key={item.id}>
                  <td className="mono-text">{item.id}</td>
                  <td style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                    {new Date(item.timestamp).toLocaleString()}
                  </td>
                  <td style={{ textTransform: 'uppercase', fontWeight: 700 }}>{item.module}</td>
                  <td className="mono-text" style={{ maxWidth: 230, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {item.targetSummary || '—'}
                  </td>
                  <td>
                    <span className={`badge ${item.isThreat ? 'badge-danger' : 'badge-safe'}`}>
                      {item.prediction}
                    </span>
                  </td>
                  <td style={{ fontWeight: 700 }}>{item.riskScore.toFixed(2)}</td>
                  <td className="mono-text">{item.modelVersion}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmModal
        open={confirmOpen}
        title="Clear Scan History?"
        message="This will permanently remove all locally recorded scan entries from this browser. Model artifacts and backend data are unaffected."
        confirmLabel="Clear History"
        onCancel={() => setConfirmOpen(false)}
        onConfirm={() => {
          clearHistory();
          setConfirmOpen(false);
          addToast('Local scan history cleared.', 'info');
        }}
      />
      </div>
    </div>
  );
}
