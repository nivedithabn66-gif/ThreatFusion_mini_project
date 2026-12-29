/**
 * WebNavigation listener for pre/post navigation inspection (including HTTP redirects).
 * Note: MV3 webNavigation callbacks are asynchronous; policy-blocked URLs
 * are redirected to warning.html and persisted via dynamic DNR rules.
 *
 * Custom blocklist enforcement is handled primarily by DNR rules installed by
 * syncAllBlockingRules(). This monitor provides defense-in-depth for ML/gov decisions
 * and for cases where DNR did not apply yet.
 */

import { getSettings } from '../services/storage_service.js';
import { isScannableUrl } from '../services/url_analyzer.js';
import { evaluateUrlForTab } from './protection_manager.js';

async function inspectNavigation(details, actionType = 'navigation') {
  if (details.frameId !== 0) return;
  if (!isScannableUrl(details.url)) return;

  const settings = await getSettings();
  if (!settings.protectionEnabled) return;
  // When URL scanning is disabled, only custom-blocklist evaluation is meaningful;
  // evaluateUrlForTab() enforces custom blocklist even when URL scanning is off.
  // We still call it so the warning redirect can happen as defense-in-depth.
  if (!settings.urlScanningEnabled) {
    // Quick path: let evaluateUrlForTab decide (it will only enforce custom blocklist).
    const res = await evaluateUrlForTab(details.url, details.tabId, {
      includeExplanation: false,
      actionType,
    });
    if (res.isThreat && res.warningUrl) {
      try { await chrome.tabs.update(details.tabId, { url: res.warningUrl }); } catch {}
    }
    return;
  }

  const res = await evaluateUrlForTab(details.url, details.tabId, {
    includeExplanation: true,
    actionType,
  });

  if (res.isThreat && res.warningUrl) {
    try {
      await chrome.tabs.update(details.tabId, { url: res.warningUrl });
    } catch {
      // Tab closed before redirect
    }
  }
}

export function initNavigationMonitor() {
  chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    inspectNavigation(details, 'navigation');
  });
  chrome.webNavigation.onCommitted?.addListener?.((details) => {
    if (Array.isArray(details.transitionQualifiers) && details.transitionQualifiers.includes('server_redirect')) {
      inspectNavigation(details, 'redirect');
    }
  });
}
