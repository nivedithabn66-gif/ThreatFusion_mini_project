/**
 * WebNavigation listener for pre/post navigation inspection (including HTTP redirects).
 * Note: MV3 webNavigation callbacks are asynchronous; policy-blocked URLs
 * are redirected to warning.html and persisted via dynamic DNR rules.
 */

import { getSettings } from '../services/storage_service.js';
import { isScannableUrl } from '../services/url_analyzer.js';
import { evaluateUrlForTab } from './protection_manager.js';

async function inspectNavigation(details, actionType = 'navigation') {
  if (details.frameId !== 0) return;
  if (!isScannableUrl(details.url)) return;

  const settings = await getSettings();
  if (!settings.protectionEnabled || !settings.urlScanningEnabled) return;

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
