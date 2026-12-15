/**
 * WebNavigation listener for pre/post navigation inspection.
 * Note: MV3 webNavigation callbacks are asynchronous; confirmed malicious URLs
 * are redirected to warning.html and also persisted via dynamic DNR rules.
 */

import { getSettings } from '../services/storage_service.js';
import { isScannableUrl } from '../services/url_analyzer.js';
import { evaluateUrlForTab } from './protection_manager.js';

export function initNavigationMonitor() {
  chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (details.frameId !== 0) return;
    if (!isScannableUrl(details.url)) return;

    const settings = await getSettings();
    if (!settings.protectionEnabled || !settings.urlScanningEnabled) return;

    const res = await evaluateUrlForTab(details.url, details.tabId, {
      includeExplanation: true,
      actionType: 'navigation',
    });

    if (res.isThreat && settings.blockMaliciousLinks && res.warningUrl) {
      try {
        await chrome.tabs.update(details.tabId, { url: res.warningUrl });
      } catch {
        // Tab closed before redirect
      }
    }
  });
}
