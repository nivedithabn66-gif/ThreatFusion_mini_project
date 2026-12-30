/**
 * Central protection coordinator: scans URLs/emails, updates tab badges,
 * installs DNR block rules for confirmed threats, and sends browser telemetry.
 */

import { sendBrowserTelemetry, sendEmailTelemetryBackend } from '../services/api_client.js';
import { analyzeEmailContent } from '../services/email_analyzer.js';
import {
  appendBlockedEvent,
  appendEmailAlert,
  appendScanHistory,
  getCachedEmailScan,
  getSettings,
  incrementEmailStats,
  matchCustomBlockedDomain,
  setCachedEmailScan,
  setTabStatus,
} from '../services/storage_service.js';
import { analyzeUrlWithCache, classificationToUserLabel, isScannableUrl, normalizeClassificationLabel } from '../services/url_analyzer.js';
import { installDynamicBlockRule } from './rule_manager.js';

const ALLOW_ONCE_URLS = new Map();

export function markUrlAllowOnce(rawUrl, ttlMs = 120000) {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, '');
    ALLOW_ONCE_URLS.set(host, Date.now() + ttlMs);
  } catch {
    // ignore invalid
  }
}

function isAllowOnceActive(rawUrl) {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, '');
    const exp = ALLOW_ONCE_URLS.get(host);
    if (!exp) return false;
    if (Date.now() > exp) {
      ALLOW_ONCE_URLS.delete(host);
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function buildWarningPageUrl(url, scanResult) {
  const cls = scanResult.classification || scanResult.prediction || 'MALICIOUS';
  const userLabel = scanResult.user_label || (cls === 'MALICIOUS' ? 'NOT LEGITIMATE' : cls === 'SAFE' || cls === 'TRUSTED' ? 'LEGITIMATE' : cls);
  const params = new URLSearchParams({
    url,
    classification: cls,
    user_label: userLabel,
    prediction: userLabel,
    blocking_reason: scanResult.blocking_reason || '',
    risk_score: scanResult.risk_score != null ? String(scanResult.risk_score) : '--',
    model_version: scanResult.model_version || 'url_v3_lr',
    country_code: scanResult.applicable_jurisdiction?.country_code || 'UNKNOWN',
    authority: scanResult.restriction_details?.authority || '',
    order_reference: scanResult.restriction_details?.order_reference || '',
    scope: scanResult.restriction_details?.scope || '',
    expires_at: scanResult.expires_at || '',
    custom_domain: scanResult.custom_domain || '',
    reasons: JSON.stringify(scanResult.reasons || []),
    timestamp: scanResult.timestamp || new Date().toISOString(),
  });
  return chrome.runtime.getURL(`warning/warning.html?${params.toString()}`);
}

export async function updateTabBadge(tabId, state) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  try {
    if (state === 'THREAT') {
      await chrome.action.setBadgeText({ tabId, text: '!' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
    } else if (state === 'SAFE') {
      await chrome.action.setBadgeText({ tabId, text: 'OK' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#059669' });
    } else if (state === 'UNAVAILABLE') {
      await chrome.action.setBadgeText({ tabId, text: '?' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
    } else {
      await chrome.action.setBadgeText({ tabId, text: '' });
    }
  } catch {
    // Tab may already be closed
  }
}

export async function evaluateUrlForTab(rawUrl, tabId = null, { includeExplanation = false, actionType = 'navigation', forceRescan = false } = {}) {
  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    const disabled = { status: 'DISABLED', url: rawUrl, prediction: 'NOT_SCANNED', isThreat: false, reasons: ['Protection is disabled in settings.'] };
    if (tabId !== null) {
      await setTabStatus(tabId, disabled);
      await updateTabBadge(tabId, 'OFF');
    }
    return disabled;
  }

  if (!isScannableUrl(rawUrl)) {
    const unsupported = { status: 'UNSUPPORTED', url: rawUrl, prediction: 'NOT_SCANNED', isThreat: false, reasons: ['Browser-internal or unsupported URL.'] };
    if (tabId !== null) {
      await setTabStatus(tabId, unsupported);
      await updateTabBadge(tabId, 'OFF');
    }
    return unsupported;
  }

  try {
    let parsedHost = '';
    try {
      parsedHost = new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      parsedHost = '';
    }
    const customMatch = matchCustomBlockedDomain(parsedHost, settings.customBlockedDomains);
    const nowIso = new Date().toISOString();

    // 1. Explicit user-configured blocklist ALWAYS takes precedence and works offline/independently of ML.
    //    This is enforced even when URL scanning is toggled off, as long as protection is enabled.
    if (customMatch) {
      const shouldBlock = !isAllowOnceActive(rawUrl);
      const reasons = [
        `Blocked by user-configured domain blocklist (USER_CONFIGURED_BLOCKLIST: ${customMatch.domain}).`,
      ];
      const record = {
        status: 'SCANNED',
        url: rawUrl,
        classification: 'UNVERIFIED',
        decision: 'UNVERIFIED',
        prediction: 'USER_BLOCKED',
        user_label: 'BLOCKED (USER POLICY)',
        final_decision: 'BLOCKED_USER_CONFIGURED',
        blocking_reason: 'USER_CONFIGURED_BLOCKLIST',
        custom_domain: customMatch.domain,
        risk_score: null,
        model_version: 'url_v3_lr',
        reasons,
        timestamp: nowIso,
      };
      if (tabId !== null) {
        await setTabStatus(tabId, record);
        await updateTabBadge(tabId, shouldBlock ? 'THREAT' : 'UNAVAILABLE');
      }
      if (shouldBlock) {
        await appendBlockedEvent({
          url: rawUrl,
          prediction: 'UNVERIFIED (USER_CONFIGURED_BLOCKLIST)',
          risk_score: null,
          model_version: 'url_v3_lr',
          reasons,
          timestamp: nowIso,
        });
      }
      return {
        ...record,
        isThreat: shouldBlock,
        warningUrl: shouldBlock ? buildWarningPageUrl(rawUrl, record) : null,
      };
    }

    // 1b. Persistent user False-Positive allowlist (saved across every session)
    const cleanUrl = String(rawUrl || '').trim().split('#')[0];
    const fpList = Array.isArray(settings.falsePositiveAllowlist) ? settings.falsePositiveAllowlist : [];
    const fpMatch = fpList.find(
      (e) => e && (e.url === cleanUrl || (parsedHost && e.domain && e.domain === parsedHost))
    );
    if (fpMatch) {
      const record = {
        status: 'SCANNED',
        url: rawUrl,
        classification: 'SAFE',
        decision: 'SAFE',
        prediction: 'BENIGN',
        user_label: 'LEGITIMATE',
        final_decision: 'SAFE',
        blocking_reason: '',
        risk_score: 0,
        confidence: 1.0,
        model_version: 'url_v3_lr',
        reasons: ['Verified LEGITIMATE from saved user False-Positive feedback (persisted across sessions).'],
        timestamp: nowIso,
      };
      if (tabId !== null) {
        await setTabStatus(tabId, record);
        await updateTabBadge(tabId, 'SAFE');
      }
      return { ...record, isThreat: false, warningUrl: null };
    }

    if (!settings.urlScanningEnabled) {
      const disabled = { status: 'DISABLED', url: rawUrl, prediction: 'NOT_SCANNED', isThreat: false, reasons: ['URL scanning is disabled in settings.'] };
      if (tabId !== null) {
        await setTabStatus(tabId, disabled);
        await updateTabBadge(tabId, 'OFF');
      }
      return disabled;
    }

    const result = await analyzeUrlWithCache(rawUrl, { includeExplanation, forceRescan });

    const classification = normalizeClassificationLabel(result.classification || result.decision || result.final_decision || 'UNVERIFIED');
    const userLabel = result.user_label || classificationToUserLabel(classification);
    const mlPrediction = result.ml_risk?.prediction || result.ml_prediction || null;
    const numericRisk = result.risk_score != null ? Number(result.risk_score) : null;
    const highRiskThreshold = Number(settings.highRiskThreshold ?? 75);
    const isHighRiskExceeded = Boolean(
      (settings.blockHighRiskSites ?? true) &&
        numericRisk !== null &&
        Number.isFinite(numericRisk) &&
        numericRisk > highRiskThreshold &&
        !['SAFE', 'TRUSTED'].includes(classification)
    );

    const blockingReason = classification === 'MALICIOUS'
      ? 'CONFIRMED_MALICIOUS'
      : classification === 'GOVERNMENT_RESTRICTED'
      ? 'GOVERNMENT_RESTRICTION'
      : isHighRiskExceeded
      ? 'HIGH_RISK_THRESHOLD_EXCEEDED'
      : classification === 'SUSPICIOUS'
      ? 'SUSPICIOUS_POLICY'
      : classification === 'UNVERIFIED'
      ? 'UNVERIFIED_POLICY'
      : '';

    // Confirmed MALICIOUS, approved GOVERNMENT_RESTRICTED, or High-Risk (>75%) pages are blocked before preview
    const policyBlocks = Boolean(
      (classification === 'MALICIOUS' && settings.blockMaliciousLinks) ||
        (classification === 'GOVERNMENT_RESTRICTED' && settings.blockGovernmentRestricted) ||
        isHighRiskExceeded
    );
    // Never block legitimate/verified-safe decisions.
    const isLegitimate = classification === 'SAFE' || classification === 'TRUSTED';
    const shouldBlock = !isLegitimate && policyBlocks && !isAllowOnceActive(rawUrl);
    const isSuspicious = classification === 'SUSPICIOUS';
    const isUnverified = classification === 'UNVERIFIED';
    const baseReasons = result.reasons || (result.reason ? [result.reason] : []);
    const reasons = isHighRiskExceeded
      ? [
          `NOT SAFE: Risk score (${numericRisk.toFixed(1)}%) exceeds ${highRiskThreshold}% safety threshold.`,
          ...baseReasons,
        ]
      : baseReasons;

    const record = {
      ...result,
      classification,
      decision: classification,
      final_decision: classification,
      prediction: mlPrediction || result.prediction || classification,
      user_label: userLabel,
      ml_prediction: mlPrediction,
      blocking_reason: blockingReason,
      custom_domain: '',
      reasons,
      timestamp: nowIso,
    };

    if (tabId !== null) {
      const isUnder75Okay = isUnverified && numericRisk !== null && Number.isFinite(numericRisk) && numericRisk < highRiskThreshold;
      await setTabStatus(tabId, record);
      await updateTabBadge(tabId, shouldBlock ? 'THREAT' : isUnder75Okay ? 'SAFE' : (isUnverified || isSuspicious) ? 'UNAVAILABLE' : 'SAFE');
    }

    if (!result.fromCache) {
      await appendScanHistory({
        module: 'url',
        url: result.url,
        prediction: classification,
        risk_score: result.risk_score,
        model_version: result.model_version,
        reasons,
        timestamp: nowIso,
      });

      if (settings.telemetryEnabled) {
        sendBrowserTelemetry({
          url: result.url,
          category: actionType,
          action: shouldBlock ? 'blocked' : isSuspicious ? 'suspicious_warning' : isUnverified ? 'unverified_caution' : 'allowed',
          prediction: classification,
          risk_score: result.risk_score || 0,
          model_version: result.model_version,
        }).catch(() => {});
      }
    }

    if (shouldBlock) {
      if (!isHighRiskExceeded || classification === 'MALICIOUS' || classification === 'GOVERNMENT_RESTRICTED') {
        await installDynamicBlockRule(result.url, record);
      }
      await appendBlockedEvent({
        url: result.url,
        prediction: isHighRiskExceeded ? `NOT SAFE (${numericRisk.toFixed(1)}%)` : classification,
        risk_score: result.risk_score,
        model_version: result.model_version,
        reasons,
        timestamp: nowIso,
      });
    }

    return {
      ...record,
      isThreat: shouldBlock,
      warningUrl: shouldBlock ? buildWarningPageUrl(result.url, record) : null,
    };
  } catch (err) {
    const unavailable = {
      status: 'UNAVAILABLE',
      url: rawUrl,
      prediction: 'NOT_SCANNED',
      risk_score: null,
      reasons: [`Protection unavailable: ${err.message}`],
      error: err.message,
      timestamp: new Date().toISOString(),
    };
    if (tabId !== null) {
      await setTabStatus(tabId, unavailable);
      await updateTabBadge(tabId, 'UNAVAILABLE');
    }
    return unavailable;
  }
}

export async function evaluateEmailPayload({
  messageKey = '',
  sender = null,
  subject = '',
  snippet = '',
  body = '',
  links = [],
  scanScope = 'deep_body',
  includeExplanation = false,
  forceRescan = false,
} = {}) {
  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    return {
      status: 'DISABLED',
      classification: 'NOT_SCANNED',
      prediction: 'NOT_SCANNED',
      scanScope,
      emailScanningConsent: Boolean(settings.emailScanningConsent),
      reasons: ['ThreatFusion protection is disabled in settings.'],
      linkResults: [],
      suspiciousLinks: [],
    };
  }

  if (scanScope === 'inbox_preview' && !settings.autoInboxScanEnabled) {
    return {
      status: 'DISABLED',
      classification: 'NOT_SCANNED',
      prediction: 'NOT_SCANNED',
      scanScope,
      emailScanningConsent: Boolean(settings.emailScanningConsent),
      reasons: ['Automatic inbox scanning is disabled in settings.'],
      linkResults: [],
      suspiciousLinks: [],
    };
  }

  if (messageKey && scanScope === 'inbox_preview' && !forceRescan) {
    const cached = await getCachedEmailScan(messageKey);
    if (cached && cached.emailScanningConsent === Boolean(settings.emailScanningConsent)) {
      return { ...cached, fromCache: true };
    }
  }

  const res = await analyzeEmailContent({
    messageKey,
    sender,
    subject,
    snippet,
    body,
    links,
    scanScope,
    includeExplanation,
  });
  const nowIso = res.timestamp || new Date().toISOString();

  if (res.status !== 'DISABLED') {
    const isFailure = res.classification === 'SCAN_UNAVAILABLE';
    const isSuspicious = ['MALICIOUS', 'GOVERNMENT_RESTRICTED', 'UNVERIFIED'].includes(res.classification);
    const didScan = Boolean(res.emailResult) || (res.linkResults || []).some((l) => l.status !== 'UNAVAILABLE');

    await incrementEmailStats({
      emailsScanned: didScan ? 1 : 0,
      suspiciousEmailsDetected: isSuspicious ? 1 : 0,
      emailScanFailures: isFailure ? 1 : 0,
    });

    if (messageKey && res.classification !== 'SCAN_UNAVAILABLE') {
      await setCachedEmailScan(messageKey, res, settings.cacheTtlMinutes || 30);
    }

    if (isSuspicious) {
      await appendEmailAlert({
        subjectPreview: subject || 'Gmail Message',
        prediction: res.classification,
        risk_score: res.risk_score,
        model_version: res.emailResult?.model_version || 'url_v3_lr',
        suspiciousLinkCount: (res.suspiciousLinks || []).length,
        reasons: res.reasons || [],
        timestamp: nowIso,
      });
    }

    if (didScan || isFailure) {
      await appendScanHistory({
        module: 'email',
        url: `Gmail (${scanScope}): ${(subject || 'Message').slice(0, 50)}`,
        prediction: res.emailCategory || res.classification,
        risk_score: res.risk_score,
        model_version: res.emailResult?.model_version || (res.linkResults?.[0]?.model_version || 'email_policy_v1'),
        reasons: res.reasons || [],
        timestamp: nowIso,
      });

      if (settings.telemetryEnabled && didScan && (scanScope !== 'inbox_preview' || isSuspicious)) {
        sendEmailTelemetryBackend({
          messageKey,
          sender: res.senderEmail || res.senderDisplay || 'unknown',
          subject: res.subjectPreview || '(No Subject)',
          classification: res.emailCategory || res.classification,
          risk_score: res.risk_score || 0,
          confidence: res.confidence ?? null,
          indicators: res.reasons || [],
          action: 'scanned',
          action_status: scanScope,
          model_version: res.emailResult?.model_version || 'email_tfidf_lr_v1',
        }).catch(() => {});
      }
    }
  }

  return res;
}

export async function recordEmailMovedToSpam(meta = {}) {
  const stats = await incrementEmailStats({ emailsMovedToSpam: 1 });
  const settings = await getSettings();
  if (settings.telemetryEnabled && meta?.subject) {
    sendEmailTelemetryBackend({
      ...meta,
      action: 'moved_to_spam',
      action_status: 'confirmed',
    }).catch(() => {});
  }
  return stats;
}

export async function recordEmailMovedToTrash(meta = {}) {
  const stats = await incrementEmailStats({ emailsMovedToTrash: 1 });
  const settings = await getSettings();
  if (settings.telemetryEnabled && meta?.subject) {
    sendEmailTelemetryBackend({
      ...meta,
      action: 'moved_to_trash',
      action_status: 'confirmed',
    }).catch(() => {});
  }
  return stats;
}

