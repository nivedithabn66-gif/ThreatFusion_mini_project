/**
 * Central protection coordinator: scans URLs/emails, updates tab badges,
 * installs DNR block rules for confirmed threats, and sends browser telemetry.
 */

import { sendBrowserTelemetry } from '../services/api_client.js';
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
import { analyzeUrlWithCache, isScannableUrl } from '../services/url_analyzer.js';
import { installDynamicBlockRule } from './rule_manager.js';

const ALLOW_ONCE_URLS = new Map();

export function markUrlAllowOnce(rawUrl, ttlMs = 120000) {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    ALLOW_ONCE_URLS.set(host, Date.now() + ttlMs);
  } catch {
    // ignore invalid
  }
}

function isAllowOnceActive(rawUrl) {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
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
  const params = new URLSearchParams({
    url,
    classification: scanResult.classification || scanResult.prediction || 'MALICIOUS',
    prediction: scanResult.classification || scanResult.prediction || 'MALICIOUS',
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

export async function evaluateUrlForTab(rawUrl, tabId = null, { includeExplanation = false, actionType = 'navigation' } = {}) {
  const settings = await getSettings();
  if (!settings.protectionEnabled || !settings.urlScanningEnabled) {
    const disabled = { status: 'DISABLED', url: rawUrl, prediction: 'NOT_SCANNED', reasons: ['URL protection is disabled in settings.'] };
    if (tabId !== null) {
      await setTabStatus(tabId, disabled);
      await updateTabBadge(tabId, 'OFF');
    }
    return disabled;
  }

  if (!isScannableUrl(rawUrl)) {
    const unsupported = { status: 'UNSUPPORTED', url: rawUrl, prediction: 'NOT_SCANNED', reasons: ['Browser-internal or unsupported URL.'] };
    if (tabId !== null) {
      await setTabStatus(tabId, unsupported);
      await updateTabBadge(tabId, 'OFF');
    }
    return unsupported;
  }

  try {
    let parsedHost = '';
    try {
      parsedHost = new URL(rawUrl).hostname.toLowerCase();
    } catch {
      parsedHost = '';
    }
    const customMatch = matchCustomBlockedDomain(parsedHost, settings.customBlockedDomains);
    const nowIso = new Date().toISOString();

    // 1. Explicit user-configured blocklist ALWAYS takes precedence and works offline/independently of ML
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
        prediction: 'UNVERIFIED',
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

    const result = await analyzeUrlWithCache(rawUrl, { includeExplanation });

    const classification = result.classification || result.decision || 'UNVERIFIED';
    const blockingReason = classification === 'MALICIOUS'
      ? 'CONFIRMED_MALICIOUS'
      : classification === 'GOVERNMENT_RESTRICTED'
      ? 'GOVERNMENT_RESTRICTION'
      : '';

    // 2. Applicable approved government restriction or confirmed malicious threat -> BLOCK
    const policyBlocks = Boolean(
      (classification === 'MALICIOUS' && settings.blockMaliciousLinks) ||
        (classification === 'GOVERNMENT_RESTRICTED' && settings.blockGovernmentRestricted)
    );
    const shouldBlock = policyBlocks && !isAllowOnceActive(rawUrl);
    const isSuspicious = classification === 'SUSPICIOUS';
    const isUnverified = classification === 'UNVERIFIED';
    const reasons = result.reasons || [];

    const record = {
      ...result,
      classification,
      decision: classification,
      blocking_reason: blockingReason,
      custom_domain: '',
      reasons,
      timestamp: nowIso,
    };

    if (tabId !== null) {
      await setTabStatus(tabId, record);
      await updateTabBadge(tabId, shouldBlock ? 'THREAT' : (isUnverified || isSuspicious) ? 'UNAVAILABLE' : 'SAFE');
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
      await installDynamicBlockRule(result.url, record);
      await appendBlockedEvent({
        url: result.url,
        prediction: classification,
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
        prediction: res.classification,
        risk_score: res.risk_score,
        model_version: res.emailResult?.model_version || (res.linkResults?.[0]?.model_version || 'email_policy_v1'),
        reasons: res.reasons || [],
        timestamp: nowIso,
      });
    }
  }

  return res;
}

export async function recordEmailMovedToSpam() {
  return incrementEmailStats({ emailsMovedToSpam: 1 });
}
