import React, { createContext, useContext, useEffect, useState } from 'react';
import { fetchHealth } from '../services/api';

const STORAGE_KEY = 'threatfusion_scan_history_v1';
const SAFE_PREDICTIONS = new Set(['BENIGN', 'LEGITIMATE']);

const ScanHistoryContext = createContext(null);

export function isThreatPrediction(prediction) {
  return Boolean(prediction) && !SAFE_PREDICTIONS.has(String(prediction).toUpperCase());
}

export function ScanHistoryProvider({ children }) {
  const [history, setHistory] = useState(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });

  const [health, setHealth] = useState({
    status: 'checking',
    modules: {},
    error: null,
    lastChecked: null,
  });

  const refreshHealth = async () => {
    try {
      const data = await fetchHealth();
      setHealth({
        status: data.status || 'healthy',
        modules: data.modules || {},
        error: null,
        lastChecked: new Date().toISOString(),
      });
    } catch (err) {
      setHealth({
        status: 'unavailable',
        modules: {},
        error: err.message,
        lastChecked: new Date().toISOString(),
      });
    }
  };

  useEffect(() => {
    refreshHealth();
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  // Note: Never store sensitive email subject/body in scan history
  const recordScan = (response, targetLabel = '') => {
    const entry = {
      id: `SCN-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
      timestamp: new Date().toISOString(),
      module: response.module,
      prediction: response.prediction,
      attackType: response.attack_type || null,
      riskScore: Number(response.risk_score ?? 0),
      confidence: response.confidence ?? null,
      modelVersion: response.model_version || 'unknown',
      targetSummary: response.module === 'email' ? '[Redacted for privacy]' : targetLabel,
      isThreat: isThreatPrediction(response.prediction),
    };
    setHistory((prev) => [entry, ...prev].slice(0, 500));
    return entry;
  };

  const clearHistory = () => setHistory([]);

  return (
    <ScanHistoryContext.Provider
      value={{ history, recordScan, clearHistory, health, refreshHealth }}
    >
      {children}
    </ScanHistoryContext.Provider>
  );
}

export function useScanHistory() {
  const ctx = useContext(ScanHistoryContext);
  if (!ctx) throw new Error('useScanHistory must be used within ScanHistoryProvider');
  return ctx;
}
