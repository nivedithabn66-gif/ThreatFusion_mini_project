/**
 * URL validation, normalization, cache-aware multi-source verification (6-state policy):
 * TRUSTED | SAFE | SUSPICIOUS | MALICIOUS | GOVERNMENT_RESTRICTED | UNVERIFIED
 */

import { explainUrlBackend, verifyUrlBackend } from './api_client.js';
import { getCachedUrlResult, getSettings, setCachedUrlResult } from './storage_service.js';

export const EXPECTED_URL_MODEL_VERSION = 'url_v3_lr';
const VALID_CLASSIFICATIONS = new Set([
  'TRUSTED',
  'SAFE',
  'SUSPICIOUS',
  'MALICIOUS',
  'GOVERNMENT_RESTRICTED',
  'UNVERIFIED',
]);

export function normalizeClassificationLabel(raw) {
  const c = String(raw || '').trim().toUpperCase().replace(/[\s\-]+/g, '_');
  if (!c) return 'UNVERIFIED';
  if (c === 'LEGITIMATE' || c === 'BENIGN') return 'SAFE';
  if (c === 'NOT_LEGITIMATE' || c === 'PHISHING' || c === 'CONFIRMED_PHISHING') return 'MALICIOUS';
  if (c === 'GOVERNMENT_RESTRICTED' || c === 'RESTRICTED') return 'GOVERNMENT_RESTRICTED';
  if (c === 'TRUSTED' || c === 'SAFE' || c === 'SUSPICIOUS' || c === 'MALICIOUS' || c === 'UNVERIFIED') return c;
  if (c === 'UNCERTAIN') return 'SUSPICIOUS';
  return 'UNVERIFIED';
}

export function classificationToUserLabel(classification) {
  const c = normalizeClassificationLabel(classification);
  if (c === 'TRUSTED' || c === 'SAFE') return 'LEGITIMATE';
  if (c === 'MALICIOUS') return 'NOT LEGITIMATE';
  if (c === 'GOVERNMENT_RESTRICTED') return 'GOVERNMENT RESTRICTED';
  if (c === 'SUSPICIOUS') return 'SUSPICIOUS';
  return 'UNVERIFIED';
}
const UNSUPPORTED_PROTOCOLS = ['chrome:', 'chrome-extension:', 'edge:', 'about:', 'file:', 'javascript:', 'data:', 'blob:'];

export function isScannableUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (UNSUPPORTED_PROTOCOLS.some((p) => lower.startsWith(p))) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if ((parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') && (parsed.port === '5000' || parsed.port === '5173')) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function normalizeUrl(rawUrl) {
  const parsed = new URL(String(rawUrl).trim());
  parsed.hash = '';
  return parsed.toString();
}

export function normalizeVerificationDecision(verifyRes) {
  if (!verifyRes || typeof verifyRes !== 'object') {
    throw new Error('Malformed verification response from backend.');
  }
  const cls = String(verifyRes.classification || '').toUpperCase();
  if (!VALID_CLASSIFICATIONS.has(cls)) {
    throw new Error(`Invalid verification classification: ${verifyRes.classification}`);
  }
  return cls;
}

export async function analyzeUrlWithCache(rawUrl, { includeExplanation = false, forceRescan = false } = {}) {
  if (!isScannableUrl(rawUrl)) {
    return {
      status: 'UNSUPPORTED',
      url: rawUrl,
      classification: 'NOT_SCANNED',
      decision: 'NOT_SCANNED',
      prediction: 'NOT_SCANNED',
      risk_score: null,
      reasons: ['Browser-internal or unsupported URL scheme.'],
    };
  }

  const normalized = normalizeUrl(rawUrl);
  const settings = await getSettings();
  const cacheKey = `${settings.countryCode || 'UNKNOWN'}::${normalized}`;
  const cached = forceRescan ? null : await getCachedUrlResult(cacheKey, EXPECTED_URL_MODEL_VERSION);
  if (cached && VALID_CLASSIFICATIONS.has(cached.classification)) {
    return {
      status: 'CACHED',
      url: normalized,
      ...cached,
      fromCache: true,
    };
  }

  const verifyRes = await verifyUrlBackend(normalized, {
    countryCode: settings.countryCode || 'UNKNOWN',
    vpnDetected: Boolean(settings.vpnMode),
  });
  const classification = normalizeVerificationDecision(verifyRes);

  let explanation = null;
  if (includeExplanation) {
    try {
      explanation = await explainUrlBackend(normalized);
    } catch {
      explanation = null;
    }
  }

  const mlRisk = verifyRes.ml_risk || {};
  const fullResult = {
    url: normalized,
    classification,
    decision: classification,
    prediction: classification,
    reason: verifyRes.reason,
    reasons: [verifyRes.reason, ...(mlRisk.reasons || [])].filter(Boolean),
    risk_score: mlRisk.risk_score ?? null,
    confidence: mlRisk.confidence ?? null,
    model_version: verifyRes.model_version || EXPECTED_URL_MODEL_VERSION,
    evidence_sources: verifyRes.evidence_sources || [],
    applicable_jurisdiction: verifyRes.applicable_jurisdiction || null,
    restriction_details: verifyRes.restriction_details || null,
    threat_intel_status: verifyRes.threat_intel_status || null,
    trust_assessment: verifyRes.trust_assessment || null,
    expires_at: verifyRes.expires_at || null,
    explanation,
  };

  // Cache only if not expired; respect shorter evidence expiration if provided
  let ttlMinutes = settings.cacheTtlMinutes || 30;
  if (verifyRes.expires_at) {
    const expMs = Date.parse(verifyRes.expires_at) - Date.now();
    if (Number.isFinite(expMs) && expMs > 0) {
      ttlMinutes = Math.min(ttlMinutes, expMs / 60000);
    }
  }
  await setCachedUrlResult(cacheKey, fullResult, ttlMinutes);

  return {
    status: 'SCANNED',
    ...fullResult,
    fromCache: false,
  };
}
