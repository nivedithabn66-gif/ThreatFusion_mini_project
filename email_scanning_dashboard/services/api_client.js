/**
 * Backend API client for ThreatFusion AI Email Scanning Dashboard.
 * Connects to the existing unified Flask backend without duplicating ML models.
 */

export function normalizeBaseUrl(rawUrl = 'http://127.0.0.1:5000') {
  return String(rawUrl || 'http://127.0.0.1:5000').trim().replace(/\/+$/, '');
}

async function requestJson(baseUrl, path, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs || 8000);
  try {
    const resp = await fetch(`${normalizeBaseUrl(baseUrl)}${path}`, {
      method: options.method || 'GET',
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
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

export async function checkBackendHealth(baseUrl) {
  return requestJson(baseUrl, '/api/health', { timeoutMs: 4000 });
}

export async function scanEmail(baseUrl, { subject = '', body = '' }) {
  return requestJson(baseUrl, '/api/email/scan', {
    method: 'POST',
    body: {
      subject: String(subject).trim().slice(0, 300),
      body: String(body).trim().slice(0, 8000),
    },
  });
}

export async function explainEmail(baseUrl, { subject = '', body = '' }) {
  return requestJson(baseUrl, '/api/explain/email', {
    method: 'POST',
    body: {
      subject: String(subject).trim().slice(0, 300),
      body: String(body).trim().slice(0, 8000),
    },
  });
}

export async function fetchEmailSummary(baseUrl) {
  return requestJson(baseUrl, '/api/monitoring/email-summary');
}

export async function recordEmailTelemetry(baseUrl, payload) {
  return requestJson(baseUrl, '/api/extension/email-telemetry', {
    method: 'POST',
    body: payload,
  });
}
