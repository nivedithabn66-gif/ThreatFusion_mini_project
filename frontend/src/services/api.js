import axios from 'axios';

const BASE_URL = (import.meta.env?.VITE_API_BASE_URL || '').replace(/\/+$/, '');
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

// Kept strictly in JS memory only if manually configured; never persisted in localStorage/sessionStorage
// and never embedded via VITE_* build env variables. Dashboard auth prefers HttpOnly session cookies.
let _inMemoryApiKey = null;
const _authListeners = new Set();

export function isPublicEndpoint(urlPath = '') {
  const clean = String(urlPath || '').split('?')[0];
  return (
    clean === '/api/health' ||
    clean.endsWith('/health') ||
    clean === '/api/auth/status' ||
    clean === '/api/auth/logout'
  );
}

export function isTrustedApiBaseUrl(baseUrl = BASE_URL) {
  const raw = String(baseUrl || '').trim();
  if (!raw) {
    return { ok: true, reason: 'same-origin' };
  }
  try {
    const currentHref =
      typeof window !== 'undefined' && window.location ? window.location.href : 'https://127.0.0.1';
    const parsed = new URL(raw, currentHref);
    const isSecureOrLoopback =
      parsed.protocol === 'https:' ||
      (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()));
    if (!isSecureOrLoopback) {
      return {
        ok: false,
        reason: 'Refusing to send API credentials over an insecure non-HTTPS remote origin.',
      };
    }
    if (typeof window !== 'undefined' && window.location && parsed.origin !== window.location.origin) {
      return {
        ok: false,
        reason: 'Refusing to send API credentials to a different backend origin.',
      };
    }
    return { ok: true, reason: 'trusted-same-origin' };
  } catch {
    return { ok: false, reason: 'Invalid backend base URL configuration.' };
  }
}

export function setInMemoryApiKey(key) {
  const trimmed = typeof key === 'string' ? key.trim() : '';
  _inMemoryApiKey = trimmed || null;
}

export function clearInMemoryApiKey() {
  _inMemoryApiKey = null;
}

export function onAuthRequired(listener) {
  _authListeners.add(listener);
  return () => _authListeners.delete(listener);
}

function notifyAuthRequired(message) {
  for (const listener of _authListeners) {
    try {
      listener(message);
    } catch {
      // Ignore UI subscriber errors
    }
  }
}

const apiClient = axios.create({
  baseURL: BASE_URL,
  timeout: 30000,
  withCredentials: true,
});

apiClient.interceptors.request.use((config) => {
  config.headers = config.headers || {};
  config.headers['X-Requested-With'] = 'ThreatFusion';

  const urlPath = config.url || '';
  if (isPublicEndpoint(urlPath)) {
    delete config.headers['X-API-Key'];
    return config;
  }

  const hasExplicitKey = Boolean(config.headers['X-API-Key']) || Boolean(_inMemoryApiKey);
  const trust = isTrustedApiBaseUrl(BASE_URL);
  if (hasExplicitKey && !trust.ok) {
    return Promise.reject(new Error(trust.reason));
  }

  if (_inMemoryApiKey && !config.headers['X-API-Key']) {
    config.headers['X-API-Key'] = _inMemoryApiKey;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (err) => {
    const status = err?.response?.status;
    if (status === 401 || status === 503) {
      _inMemoryApiKey = null;
      const urlPath = err?.config?.url || '';
      if (!isPublicEndpoint(urlPath) && status === 401) {
        notifyAuthRequired(err?.response?.data?.error || 'Authentication required: sign in with an API key.');
      }
    }
    return Promise.reject(err);
  }
);

function extractErrorMessage(err) {
  if (err?.response?.data?.error) {
    return err.response.data.error;
  }
  if (err?.code === 'ECONNABORTED') {
    return 'Request timed out while waiting for the ThreatFusion AI backend.';
  }
  if (err?.message && !err?.response && err.message.startsWith('Refusing to send API credentials')) {
    return err.message;
  }
  if (!err?.response) {
    return 'Unable to reach the ThreatFusion AI backend. Verify the Flask server is running and VITE_API_BASE_URL is configured.';
  }
  return `Server responded with status ${err.response.status}.`;
}

export async function fetchAuthStatus() {
  try {
    const { data } = await apiClient.get('/api/auth/status');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function authenticateWithApiKey(apiKey) {
  const trimmed = typeof apiKey === 'string' ? apiKey.trim() : '';
  if (!trimmed) {
    throw new Error('Please enter a valid backend API key.');
  }
  const trust = isTrustedApiBaseUrl(BASE_URL);
  if (!trust.ok) {
    throw new Error(trust.reason);
  }
  try {
    const { data } = await apiClient.post(
      '/api/auth/session',
      {},
      { headers: { 'X-API-Key': trimmed } }
    );
    _inMemoryApiKey = null;
    return data;
  } catch (err) {
    _inMemoryApiKey = null;
    throw new Error(extractErrorMessage(err));
  }
}

export async function logoutSession() {
  _inMemoryApiKey = null;
  try {
    const { data } = await apiClient.post('/api/auth/logout', {});
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchHealth() {
  try {
    const { data } = await apiClient.get('/api/health');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanUrl(url) {
  try {
    const [scanRes, verifyRes] = await Promise.allSettled([
      apiClient.post('/api/url/scan', { url }),
      apiClient.post('/api/url/verify', { url }),
    ]);
    if (scanRes.status === 'rejected') {
      throw scanRes.reason;
    }
    const data = { ...scanRes.value.data };
    if (verifyRes.status === 'fulfilled' && verifyRes.value?.data) {
      const v = verifyRes.value.data;
      const vCls = String(v.classification || '').toUpperCase();
      data.classification = vCls;
      data.verification = v;
      if (vCls === 'MALICIOUS' || vCls === 'GOVERNMENT_RESTRICTED') {
        data.prediction = vCls === 'MALICIOUS' ? 'PHISHING' : vCls;
        data.risk_score = Math.max(Number(data.risk_score || 0), Number(v.ml_risk?.risk_score ?? 100));
        if (v.reason) data.reasons = [v.reason, ...(data.reasons || [])];
      } else if ((vCls === 'UNVERIFIED' || vCls === 'SUSPICIOUS') && ['BENIGN', 'LEGITIMATE'].includes(String(data.prediction || '').toUpperCase())) {
        data.prediction = vCls;
        if (v.reason) data.reasons = [v.reason, ...(data.reasons || [])];
      }
    }
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanEmail({ subject, body }) {
  try {
    const { data } = await apiClient.post('/api/email/scan', { subject, body });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanNetworkJson(flowPayload) {
  try {
    const { data } = await apiClient.post('/api/network/scan', flowPayload);
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function scanNetworkCsv(file, onProgress) {
  try {
    const formData = new FormData();
    formData.append('file', file);
    const { data } = await apiClient.post('/api/network/scan', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      onUploadProgress: (evt) => {
        if (onProgress && evt.total) {
          onProgress(Math.round((evt.loaded * 100) / evt.total));
        }
      },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Explainable AI
export async function explainUrl(url) {
  try {
    const { data } = await apiClient.post('/api/explain/url', { url });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function explainEmail({ subject, body }) {
  try {
    const { data } = await apiClient.post('/api/explain/email', { subject, body });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function explainNetwork(flowPayload) {
  try {
    const { data } = await apiClient.post('/api/explain/network', flowPayload);
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Threat Intelligence & Graph
export async function fetchIntelligenceOverview() {
  try {
    const { data } = await apiClient.get('/api/intelligence/overview');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchIncidents() {
  try {
    const { data } = await apiClient.get('/api/intelligence/incidents');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchIncidentDetail(incidentId) {
  try {
    const { data } = await apiClient.get(`/api/intelligence/incidents/${incidentId}`);
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function submitIncidentFeedback(incidentId, verdict, notes = '') {
  try {
    const { data } = await apiClient.post(`/api/intelligence/incidents/${incidentId}/feedback`, {
      verdict,
      notes,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function correlateIndicator(indicator) {
  try {
    const { data } = await apiClient.post('/api/intelligence/correlate', { indicator });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchThreatGraph(module = 'all', severity = 'all') {
  try {
    const { data } = await apiClient.get('/api/intelligence/graph', {
      params: { module, severity },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// AI Security Copilot
export async function askCopilot(question, incidentId = null) {
  try {
    const { data } = await apiClient.post('/api/copilot/chat', {
      question,
      incident_id: incidentId,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Live SOC Monitoring
export async function fetchMonitoringFeed(module = 'all', severity = 'all') {
  try {
    const { data } = await apiClient.get('/api/monitoring/feed', {
      params: { module, severity },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchEmailSecuritySummary() {
  try {
    const { data } = await apiClient.get('/api/monitoring/email-summary');
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

// Universal Auto-Detect Scanner & Tested Data Store
export async function scanAuto(input) {
  try {
    const { data } = await apiClient.post('/api/scan/auto', { input });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function fetchTestedData(module = 'all', limit = 100) {
  try {
    const { data } = await apiClient.get('/api/tested-data', {
      params: { module, limit },
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function labelTestedSample(sampleId, analystLabel) {
  try {
    const { data } = await apiClient.post(`/api/tested-data/${sampleId}/label`, {
      analyst_label: analystLabel,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}

export async function trainCandidateFromTested(module, useModelPredictions = true) {
  try {
    const { data } = await apiClient.post('/api/tested-data/train-candidate', {
      module,
      use_model_predictions: useModelPredictions,
    });
    return data;
  } catch (err) {
    throw new Error(extractErrorMessage(err));
  }
}
