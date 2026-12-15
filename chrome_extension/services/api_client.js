/**
 * Backend API client for ThreatFusion AI Flask service.
 * Uses configurable backendUrl and optional X-API-Key stored in chrome.storage.local.
 */

import { getSettings } from './storage_service.js';

async function requestJson(path, options = {}) {
  const settings = await getSettings();
  const baseUrl = String(settings.backendUrl || 'http://127.0.0.1:5000').replace(/\/+$/, '');
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (settings.apiKey && settings.apiKey.trim()) {
    headers['X-API-Key'] = settings.apiKey.trim();
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs || 8000);
  try {
    const resp = await fetch(`${baseUrl}${path}`, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
      signal: controller.signal,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Backend returned HTTP ${resp.status}`);
    }
    return data;
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkBackendHealth() {
  return requestJson('/api/health', { timeoutMs: 4000 });
}

export async function scanUrlBackend(url) {
  return requestJson('/api/url/scan', {
    method: 'POST',
    body: { url },
  });
}

export async function explainUrlBackend(url) {
  return requestJson('/api/explain/url', {
    method: 'POST',
    body: { url },
  });
}

export async function scanEmailBackend({ subject = '', body = '' }) {
  return requestJson('/api/email/scan', {
    method: 'POST',
    body: { subject, body },
  });
}

export async function explainEmailBackend({ subject = '', body = '' }) {
  return requestJson('/api/explain/email', {
    method: 'POST',
    body: { subject, body },
  });
}

export async function sendBrowserTelemetry({ url, category, action, prediction, risk_score, model_version }) {
  return requestJson('/api/extension/telemetry', {
    method: 'POST',
    body: { url, category, action, prediction, risk_score, model_version },
  });
}

export async function reportFalsePositiveBackend({ url, notes = '', incident_id = 'EXTENSION-FP' }) {
  return requestJson('/api/extension/false-positive', {
    method: 'POST',
    body: { url, notes, incident_id },
  });
}

export async function fetchIncidentsBackend() {
  return requestJson('/api/intelligence/incidents');
}

export async function fetchOverviewBackend() {
  return requestJson('/api/intelligence/overview');
}
