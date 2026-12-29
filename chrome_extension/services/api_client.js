/**
 * Backend API client for ThreatFusion AI Flask service.
 * Uses configurable backendUrl without embedding any shared API secret.
 */

import { getSettings } from './storage_service.js';

async function requestJson(path, options = {}) {
  const settings = await getSettings();
  const baseUrl = String(settings.backendUrl || 'http://127.0.0.1:5000').replace(/\/+$/, '');
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };

  const maxRetries = Math.min(Math.max(Number(options.retries ?? 1), 0), 2);
  const timeoutMs = Number(options.timeoutMs || 8000);
  let lastError = null;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(`${baseUrl}${path}`, {
        method: options.method || 'GET',
        headers,
        body: options.body ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        const err = new Error(data.error || `Backend returned HTTP ${resp.status}`);
        err.status = resp.status;
        if ((resp.status >= 500 || resp.status === 429) && attempt < maxRetries) {
          lastError = err;
          const waitMs = resp.status === 429 ? 500 * (attempt + 1) : 300 * (attempt + 1);
          await new Promise((r) => setTimeout(r, waitMs));
          continue;
        }
        throw err;
      }
      return data;
    } catch (err) {
      lastError = err?.name === 'AbortError' ? new Error(`Backend request timed out after ${timeoutMs}ms`) : err;
      if (attempt < maxRetries && (!err?.status || err.status >= 500 || err.status === 429)) {
        await new Promise((r) => setTimeout(r, 300 * (attempt + 1)));
        continue;
      }
      throw lastError;
    } finally {
      clearTimeout(timeout);
    }
  }
  throw lastError || new Error('Backend request failed');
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

export async function verifyUrlBackend(url, { countryCode = 'UNKNOWN', vpnDetected = false } = {}) {
  return requestJson('/api/url/verify', {
    method: 'POST',
    body: { url, country_code: countryCode, vpn_detected: vpnDetected },
  });
}

export async function fetchProvidersStatusBackend() {
  return requestJson('/api/verification/providers');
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
    timeoutMs: 10000,
    retries: 1,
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

export async function sendEmailTelemetryBackend({
  messageKey = '',
  sender = '',
  subject = '',
  classification = 'UNVERIFIED',
  risk_score = 0,
  confidence = null,
  indicators = [],
  action = 'scanned',
  action_status = 'completed',
  model_version = 'email_tfidf_lr_v1',
}) {
  return requestJson('/api/extension/email-telemetry', {
    method: 'POST',
    body: {
      message_key: messageKey,
      sender,
      subject,
      classification,
      risk_score,
      confidence,
      indicators,
      action,
      action_status,
      model_version,
    },
  });
}

export async function reportFalsePositiveBackend({ url, notes = '', incident_id = 'EXTENSION-FP' }) {
  return requestJson('/api/extension/false-positive', {
    method: 'POST',
    body: { url, notes, incident_id },
  });
}

export async function markNotLegitimateBackend({ url, notes = '', incident_id = 'EXTENSION-NOT-LEGIT' }) {
  return requestJson('/api/extension/mark-not-legitimate', {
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
