/**
 * ThreatFusion AI MV3 Background Service Worker.
 */

import {
  checkBackendHealth,
  fetchIncidentsBackend,
  fetchOverviewBackend,
  markNotLegitimateBackend,
  reportFalsePositiveBackend,
} from '../services/api_client.js';
import {
  addFalsePositiveAllowlistEntry,
  clearCachedUrlForHost,
  getEmailStats,
  getSettings,
  getTabStatus,
  normalizeDomainEntry,
  removeFalsePositiveAllowlistEntry,
  saveSettings,
} from '../services/storage_service.js';
import { initNavigationMonitor } from './navigation_monitor.js';
import { evaluateEmailPayload, evaluateUrlForTab, markUrlAllowOnce, recordEmailMovedToSpam, recordEmailMovedToTrash } from './protection_manager.js';
import { clearAllDynamicRules, getDynamicBlockRules, installTemporaryAllowRule, pruneExpiredTemporaryAllowRules, syncAllBlockingRules } from './rule_manager.js';

initNavigationMonitor();
// Authoritative sync on service-worker startup (covers install/update/browser restart/SW wake).
syncAllBlockingRules().then(() => pruneExpiredTemporaryAllowRules()).catch(() => {});

chrome.runtime.onInstalled.addListener(async () => {
  await syncAllBlockingRules();
  await pruneExpiredTemporaryAllowRules();
});

chrome.runtime.onStartup.addListener(async () => {
  await syncAllBlockingRules();
  await pruneExpiredTemporaryAllowRules();
});

chrome.storage?.onChanged?.addListener?.(async (changes, areaName) => {
  if (areaName !== 'local' || !changes.tf_settings?.newValue) return;
  await syncAllBlockingRules(changes.tf_settings.newValue);
});

const PRIVILEGED_TYPES = new Set([
  'TF_GET_DNR_RULES',
  'TF_CLEAR_DNR_RULES',
  'TF_REPORT_FP',
  'TF_GET_SOC_SUMMARY',
  'TF_SYNC_BLOCKING_RULES',
]);

function isExtensionPageSender(sender) {
  const extPrefix = chrome.runtime.getURL('');
  return typeof sender?.url === 'string' && sender.url.startsWith(extPrefix);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender?.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: 'Unauthorized sender.' });
    return false;
  }
  if (PRIVILEGED_TYPES.has(message?.type) && !isExtensionPageSender(sender)) {
    sendResponse({ ok: false, error: 'Privileged action restricted to extension pages.' });
    return false;
  }
  (async () => {
    try {
      switch (message?.type) {
        case 'TF_SCAN_URL': {
          const tabId = message.tabId ?? sender?.tab?.id ?? null;
          const res = await evaluateUrlForTab(message.url, tabId, {
            includeExplanation: Boolean(message.includeExplanation),
            actionType: message.actionType || 'link_click',
            forceRescan: Boolean(message.forceRescan || message.actionType === 'popup_rescan'),
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_SCAN_EMAIL': {
          const res = await evaluateEmailPayload({
            messageKey: message.messageKey || '',
            sender: message.sender || null,
            subject: message.subject || '',
            snippet: message.snippet || '',
            body: message.body || '',
            links: message.links || [],
            scanScope: message.scanScope || (message.body ? 'deep_body' : 'inbox_preview'),
            includeExplanation: Boolean(message.includeExplanation),
            forceRescan: Boolean(message.forceRescan),
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_GET_EMAIL_SETTINGS': {
          const s = await getSettings();
          sendResponse({
            ok: true,
            data: {
              protectionEnabled: Boolean(s.protectionEnabled),
              urlScanningEnabled: Boolean(s.urlScanningEnabled),
              emailScanningConsent: Boolean(s.emailScanningConsent),
              autoInboxScanEnabled: Boolean(s.autoInboxScanEnabled),
              preOpenProtectionEnabled: Boolean(s.preOpenProtectionEnabled),
              suspiciousEmailWarningsEnabled: Boolean(s.suspiciousEmailWarningsEnabled),
            },
          });
          break;
        }
        case 'TF_SYNC_BLOCKING_RULES': {
          const syncRes = await syncAllBlockingRules();
          sendResponse({ ok: syncRes.ok, data: syncRes, error: syncRes.error || undefined });
          break;
        }
        case 'TF_ALLOW_ONCE': {
          markUrlAllowOnce(message.url);
          const allowRuleId = await installTemporaryAllowRule(message.url);
          sendResponse({ ok: true, data: { allowRuleId } });
          break;
        }
        case 'TF_ENABLE_EMAIL_CONSENT': {
          const next = await saveSettings({ emailScanningConsent: true });
          sendResponse({ ok: true, data: { emailScanningConsent: Boolean(next.emailScanningConsent) } });
          break;
        }
        case 'TF_EMAIL_MOVED_TO_SPAM': {
          const stats = await recordEmailMovedToSpam(message.meta || {});
          sendResponse({ ok: true, data: stats });
          break;
        }
        case 'TF_EMAIL_MOVED_TO_TRASH': {
          const stats = await recordEmailMovedToTrash(message.meta || {});
          sendResponse({ ok: true, data: stats });
          break;
        }
        case 'TF_GET_EMAIL_STATS': {
          const stats = await getEmailStats();
          sendResponse({ ok: true, data: stats });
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
          let res = { status: 'saved_locally' };
          try {
            res = await reportFalsePositiveBackend({
              url: message.url,
              notes: message.notes || '',
            });
          } catch {
            res = { status: 'saved_locally' };
          }
          await addFalsePositiveAllowlistEntry(message.url);
          await clearCachedUrlForHost(message.url);
          await syncAllBlockingRules();
          markUrlAllowOnce(message.url);
          await installTemporaryAllowRule(message.url);
          await evaluateUrlForTab(message.url, sender?.tab?.id ?? null, {
            includeExplanation: false,
            actionType: 'false_positive_allow',
            forceRescan: true,
          });
          sendResponse({ ok: true, data: res });
          break;
        }
        case 'TF_MARK_NOT_LEGIT': {
          let backendRes = null;
          try {
            backendRes = await markNotLegitimateBackend({
              url: message.url,
              notes: message.notes || 'User marked website as Not Legitimate from extension popup.',
            });
          } catch {
            backendRes = null;
          }
          await removeFalsePositiveAllowlistEntry(message.url);
          await clearCachedUrlForHost(message.url);
          try {
            const parsedHost = new URL(message.url).hostname;
            const entry = normalizeDomainEntry({ domain: parsedHost, includeSubdomains: false });
            if (entry) {
              const curSettings = await getSettings();
              const existing = Array.isArray(curSettings.customBlockedDomains) ? curSettings.customBlockedDomains : [];
              if (!existing.some((d) => d.domain === entry.domain)) {
                await saveSettings({ customBlockedDomains: [...existing, entry] });
              }
            }
          } catch {
            // Invalid URL hostname
          }
          await syncAllBlockingRules();
          const tabId = message.tabId ?? sender?.tab?.id ?? null;
          const evalRes = await evaluateUrlForTab(message.url, tabId, {
            includeExplanation: false,
            actionType: 'user_mark_not_legit',
            forceRescan: true,
          });
          if (tabId !== null && evalRes?.warningUrl) {
            try {
              await chrome.tabs.update(tabId, { url: evalRes.warningUrl });
            } catch {
              // Tab unavailable
            }
          }
          sendResponse({ ok: true, data: evalRes, backend: backendRes });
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
        case 'TF_OPEN_EXTENSION_DASHBOARD': {
          const targetPath = message?.target === 'email'
            ? 'dashboard/dashboard.html#email'
            : 'dashboard/dashboard.html';
          await chrome.tabs.create({ url: chrome.runtime.getURL(targetPath) });
          sendResponse({ ok: true });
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
