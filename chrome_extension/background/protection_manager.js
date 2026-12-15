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
  getSettings,
  setTabStatus,
} from '../services/storage_service.js';
import { analyzeUrlWithCache, isScannableUrl } from '../services/url_analyzer.js';
import { installDynamicBlockRule } from './rule_manager.js';

export function buildWarningPageUrl(url, scanResult) {
  const params = new URLSearchParams({
    url,
    prediction: scanResult.prediction || 'PHISHING',
    risk_score: String(scanResult.risk_score ?? 0),
    model_version: scanResult.model_version || 'url_v2_lr',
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
    const result = await analyzeUrlWithCache(rawUrl, { includeExplanation });
    const isThreat = ['PHISHING', 'MALICIOUS', 'ATTACK'].includes(String(result.prediction).toUpperCase());
    const nowIso = new Date().toISOString();
    const record = { ...result, timestamp: nowIso };

    if (tabId !== null) {
      await setTabStatus(tabId, record);
      await updateTabBadge(tabId, isThreat ? 'THREAT' : 'SAFE');
    }

    if (!result.fromCache) {
      await appendScanHistory({
        module: 'url',
        url: result.url,
        prediction: result.prediction,
        risk_score: result.risk_score,
        model_version: result.model_version,
        reasons: result.reasons || [],
        timestamp: nowIso,
      });

      if (settings.telemetryEnabled) {
        sendBrowserTelemetry({
          url: result.url,
          category: actionType,
          action: isThreat ? 'detected_threat' : 'allowed',
          prediction: result.prediction,
          risk_score: result.risk_score,
          model_version: result.model_version,
        }).catch(() => {});
      }
    }

    if (isThreat && settings.blockMaliciousLinks) {
      await installDynamicBlockRule(result.url, record);
      await appendBlockedEvent({
        url: result.url,
        prediction: result.prediction,
        risk_score: result.risk_score,
        model_version: result.model_version,
        reasons: result.reasons || [],
        timestamp: nowIso,
      });
    }

    return { ...record, isThreat, warningUrl: isThreat ? buildWarningPageUrl(result.url, record) : null };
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

export async function evaluateEmailPayload({ subject = '', body = '', links = [] }) {
  const res = await analyzeEmailContent({ subject, body, links });
  const nowIso = new Date().toISOString();

  if (res.emailResult) {
    const isThreat = ['PHISHING', 'MALICIOUS'].includes(String(res.emailResult.prediction).toUpperCase());
    const suspiciousLinks = (res.linkResults || []).filter((l) =>
      ['PHISHING', 'MALICIOUS'].includes(String(l.prediction).toUpperCase())
    );
    if (isThreat || suspiciousLinks.length > 0) {
      await appendEmailAlert({
        subjectPreview: subject || 'Gmail Message',
        prediction: res.emailResult.prediction,
        risk_score: res.emailResult.risk_score,
        model_version: res.emailResult.model_version,
        suspiciousLinkCount: suspiciousLinks.length,
        reasons: res.emailResult.reasons || [],
        timestamp: nowIso,
      });
    }
    await appendScanHistory({
      module: 'email',
      url: `Gmail: ${(subject || 'Message').slice(0, 50)}`,
      prediction: res.emailResult.prediction,
      risk_score: res.emailResult.risk_score,
      model_version: res.emailResult.model_version,
      reasons: res.emailResult.reasons || [],
      timestamp: nowIso,
    });
  }

  return res;
}
