/**
 * ThreatFusion AI MV3 Background Service Worker.
 */

import {
  checkBackendHealth,
  fetchIncidentsBackend,
  fetchOverviewBackend,
  reportFalsePositiveBackend,
} from '../services/api_client.js';
import { getSettings, getTabStatus } from '../services/storage_service.js';
import { initNavigationMonitor } from './navigation_monitor.js';
import { evaluateEmailPayload, evaluateUrlForTab } from './protection_manager.js';
import { clearAllDynamicRules, getDynamicBlockRules } from './rule_manager.js';

initNavigationMonitor();

chrome.runtime.onInstalled.addListener(async () => {
  await getSettings();
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      switch (message?.type) {
        case 'TF_SCAN_URL': {
          const tabId = message.tabId ?? sender?.tab?.id ?? null;
          const res = await evaluateUrlForTab(message.url, tabId, {
            includeExplanation: Boolean(message.includeExplanation),
            actionType: message.actionType || 'link_click',
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_SCAN_EMAIL': {
          const res = await evaluateEmailPayload({
            subject: message.subject || '',
            body: message.body || '',
            links: message.links || [],
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_GET_TAB_STATUS': {
          const tabId = message.tabId ?? sender?.tab?.id;
          const status = tabId !== undefined ? await getTabStatus(tabId) : null;
          sendResponse({ ok: true, data: status });
          break;
        }
        case 'TF_GET_HEALTH': {
          const health = await checkBackendHealth();
          sendResponse({ ok: true, data: health });
          break;
        }
        case 'TF_GET_DNR_RULES': {
          const rules = await getDynamicBlockRules();
          sendResponse({ ok: true, data: rules });
          break;
        }
        case 'TF_CLEAR_DNR_RULES': {
          const cleared = await clearAllDynamicRules();
          sendResponse({ ok: true, data: { cleared } });
          break;
        }
        case 'TF_REPORT_FP': {
          const res = await reportFalsePositiveBackend({
            url: message.url,
            notes: message.notes || '',
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_GET_SOC_SUMMARY': {
          const [overview, incidents] = await Promise.all([
            fetchOverviewBackend(),
            fetchIncidentsBackend(),
          ]);
          sendResponse({ ok: true, data: { overview, incidents: incidents.incidents || [] } });
          break;
        }
        default:
          sendResponse({ ok: false, error: `Unknown message type: ${message?.type}` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || 'Service worker error' });
    }
  })();
  return true; // Keep message channel open for async response
});
