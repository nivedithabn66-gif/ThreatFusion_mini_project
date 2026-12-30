/**
 * Chrome Storage wrapper for ThreatFusion AI settings, model-version-aware URL cache,
 * scan history, blocked events, email alerts, and browser telemetry.
 * Raw email bodies are NEVER stored persistently.
 */

export const DEFAULT_CUSTOM_BLOCKED_DOMAINS = [
  { domain: 'hitv.app', includeSubdomains: true, addedAt: '2026-12-15T00:00:00.000Z' },
  { domain: 'castleapp.com', includeSubdomains: true, addedAt: '2026-12-15T00:00:00.000Z' },
];

function getStorageArea() {
  if (typeof chrome !== 'undefined' && chrome?.storage?.local) {
    return chrome.storage.local;
  }
  const mem = {};
  return {
    async get(keys) {
      const keyList = Array.isArray(keys) ? keys : typeof keys === 'string' ? [keys] : Object.keys(keys || {});
      const out = {};
      for (const k of keyList) {
        try {
          const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(`tf_http::${k}`) : mem[k];
          if (raw != null) out[k] = typeof raw === 'string' ? JSON.parse(raw) : raw;
        } catch {
          // ignore storage read error
        }
      }
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj || {})) {
        try {
          if (typeof localStorage !== 'undefined') localStorage.setItem(`tf_http::${k}`, JSON.stringify(v));
          else mem[k] = v;
        } catch {
          // ignore storage write error
        }
      }
    },
  };
}

const VALID_DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export const DEFAULT_SETTINGS = {
  backendUrl: 'http://127.0.0.1:5000',
  protectionEnabled: true,
  urlScanningEnabled: true,
  emailScanningConsent: false, // Explicit opt-in required before inspecting Gmail text
  autoInboxScanEnabled: true,
  preOpenProtectionEnabled: true,
  suspiciousEmailWarningsEnabled: true,
  telemetryEnabled: true,
  blockMaliciousLinks: true,
  blockGovernmentRestricted: true,
  blockHighRiskSites: true,
  highRiskThreshold: 75,
  blockSuspiciousSites: false,
  blockUnverifiedSites: false,
  // Legacy default; authoritative seeding is handled by getSettings() migration.
  customBlockedDomains: DEFAULT_CUSTOM_BLOCKED_DOMAINS,
  falsePositiveAllowlist: [],
  blocklistDefaultsSeeded: false,
  countryCode: 'IN',
  vpnMode: false,
  theme: 'light', // Default theme: Light
  cacheTtlMinutes: 30,
};

export function normalizeDomainEntry(raw) {
  const domain = String(typeof raw === 'string' ? raw : raw?.domain || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split('?')[0]
    .split('#')[0]
    .split(':')[0]
    .replace(/^\*\./, '')
    .replace(/\.+$/, '');
  if (!domain || !VALID_DOMAIN_RE.test(domain)) return null;
  const includeSubdomains = typeof raw === 'object' && raw !== null
    ? Boolean(raw.includeSubdomains ?? true)
    : true;
  const addedAt = (typeof raw === 'object' && raw?.addedAt) || new Date().toISOString();
  return { domain, includeSubdomains, addedAt };
}

export function matchCustomBlockedDomain(hostname, customBlockedDomains = []) {
  const host = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host) return null;
  for (const entry of customBlockedDomains || []) {
    const norm = normalizeDomainEntry(entry);
    if (!norm) continue;
    if (host === norm.domain) {
      return norm;
    }
    if (norm.includeSubdomains && host.endsWith(`.${norm.domain}`)) {
      return norm;
    }
  }
  return null;
}

const MAX_HISTORY = 150;
const MAX_ALERTS = 100;
const MAX_CACHE_ENTRIES = 300;
const MAX_EMAIL_CACHE_ENTRIES = 200;

export const DEFAULT_EMAIL_STATS = {
  emailsScanned: 0,
  suspiciousEmailsDetected: 0,
  emailsMovedToSpam: 0,
  emailsMovedToTrash: 0,
  emailScanFailures: 0,
};

export async function getSettings() {
  const res = await getStorageArea().get('tf_settings');
  const stored = (res.tf_settings && typeof res.tf_settings === 'object') ? res.tf_settings : {};
  const merged = { ...DEFAULT_SETTINGS, ...stored };

  // One-time migration: ensure the required default blocked domains exist.
  // This repairs installs/upgrades where defaults were lost (e.g. empty list saved before
  // defaults existed, or merge-overwrite). After this runs once, user removals are respected
  // because blocklistDefaultsSeeded remains true.
  const storedList = Array.isArray(stored.customBlockedDomains) ? stored.customBlockedDomains : null;
  const hasBlocklistField = storedList !== null;
  if (!stored.blocklistDefaultsSeeded && hasBlocklistField) {
    const byDomain = new Map();
    for (const entry of storedList) {
      const norm = normalizeDomainEntry(entry);
      if (norm) byDomain.set(norm.domain, norm);
    }
    for (const def of DEFAULT_CUSTOM_BLOCKED_DOMAINS) {
      const norm = normalizeDomainEntry(def);
      if (norm && !byDomain.has(norm.domain)) byDomain.set(norm.domain, norm);
    }
    merged.customBlockedDomains = Array.from(byDomain.values());
    merged.blocklistDefaultsSeeded = true;
    await getStorageArea().set({ tf_settings: merged });
  } else if (!stored.blocklistDefaultsSeeded && !hasBlocklistField) {
    // Fresh or legacy-no-field: defaults already come from DEFAULT_SETTINGS merge.
    merged.blocklistDefaultsSeeded = true;
    await getStorageArea().set({ tf_settings: merged });
  }
  // Defensive: always normalize persisted entries (drops malformed garbage).
  if (Array.isArray(merged.customBlockedDomains)) {
    const seen = new Set();
    const normalized = [];
    for (const entry of merged.customBlockedDomains) {
      const norm = normalizeDomainEntry(entry);
      if (norm && !seen.has(norm.domain)) { seen.add(norm.domain); normalized.push(norm); }
    }
    merged.customBlockedDomains = normalized;
  }
  return merged;
}

export async function saveSettings(partial) {
  const current = await getSettings();
  const next = { ...current, ...partial };
  await getStorageArea().set({ tf_settings: next });
  return next;
}

export async function getCachedUrlResult(normalizedUrl, expectedModelVersion = null) {
  const res = await getStorageArea().get('tf_url_cache');
  const cache = res.tf_url_cache || {};
  const entry = cache[normalizedUrl];
  if (!entry) return null;

  if (Date.now() > entry.expiresAt) {
    delete cache[normalizedUrl];
    await getStorageArea().set({ tf_url_cache: cache });
    return null;
  }
  if (expectedModelVersion && entry.result?.model_version !== expectedModelVersion) {
    return null;
  }
  return entry.result;
}

export async function setCachedUrlResult(normalizedUrl, result, ttlMinutes = 30) {
  const res = await getStorageArea().get('tf_url_cache');
  const cache = res.tf_url_cache || {};
  const keys = Object.keys(cache);
  if (keys.length >= MAX_CACHE_ENTRIES) {
    // Evict oldest entry
    let oldestKey = keys[0];
    for (const k of keys) {
      if ((cache[k]?.cachedAt || 0) < (cache[oldestKey]?.cachedAt || 0)) {
        oldestKey = k;
      }
    }
    delete cache[oldestKey];
  }
  cache[normalizedUrl] = {
    result,
    cachedAt: Date.now(),
    expiresAt: Date.now() + ttlMinutes * 60 * 1000,
  };
  await getStorageArea().set({ tf_url_cache: cache });
}

export async function clearUrlCache() {
  await getStorageArea().set({ tf_url_cache: {} });
}

export async function clearCachedUrlForHost(rawUrl) {
  let host = '';
  try {
    host = new URL(rawUrl).hostname.toLowerCase();
  } catch {
    host = '';
  }
  const res = await getStorageArea().get('tf_url_cache');
  const cache = res.tf_url_cache || {};
  let changed = false;
  for (const key of Object.keys(cache)) {
    if (key.includes(rawUrl.split('#')[0]) || (host && key.toLowerCase().includes(host))) {
      delete cache[key];
      changed = true;
    }
  }
  if (changed) {
    await getStorageArea().set({ tf_url_cache: cache });
  }
}

export async function addFalsePositiveAllowlistEntry(rawUrl) {
  const cleanUrl = String(rawUrl || '').trim().split('#')[0];
  let host = '';
  try {
    host = new URL(cleanUrl).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    host = '';
  }
  if (!cleanUrl && !host) return [];
  const settings = await getSettings();
  const list = Array.isArray(settings.falsePositiveAllowlist) ? settings.falsePositiveAllowlist : [];
  const next = list.filter((e) => e?.url !== cleanUrl && (!host || e?.domain !== host));
  next.unshift({ url: cleanUrl, domain: host, addedAt: new Date().toISOString() });
  const trimmed = next.slice(0, 200);
  const customBlocked = (Array.isArray(settings.customBlockedDomains) ? settings.customBlockedDomains : []).filter(
    (d) => (typeof d === 'string' ? d : d?.domain)?.toLowerCase() !== host
  );
  await saveSettings({ falsePositiveAllowlist: trimmed, customBlockedDomains: customBlocked });
  return trimmed;
}

export async function removeFalsePositiveAllowlistEntry(rawUrl) {
  const cleanUrl = String(rawUrl || '').trim().split('#')[0];
  let host = '';
  try {
    host = new URL(cleanUrl).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    host = '';
  }
  const settings = await getSettings();
  const list = Array.isArray(settings.falsePositiveAllowlist) ? settings.falsePositiveAllowlist : [];
  const next = list.filter((e) => e?.url !== cleanUrl && (!host || e?.domain !== host));
  if (next.length !== list.length) {
    await saveSettings({ falsePositiveAllowlist: next });
  }
  return next;
}

export async function appendScanHistory(entry) {
  const res = await getStorageArea().get('tf_scan_history');
  const list = Array.isArray(res.tf_scan_history) ? res.tf_scan_history : [];
  const next = [{ ...entry, timestamp: entry.timestamp || new Date().toISOString() }, ...list].slice(0, MAX_HISTORY);
  await getStorageArea().set({ tf_scan_history: next });
  return next;
}

export async function getScanHistory() {
  const res = await getStorageArea().get('tf_scan_history');
  return Array.isArray(res.tf_scan_history) ? res.tf_scan_history : [];
}

export async function appendBlockedEvent(entry) {
  const res = await getStorageArea().get('tf_blocked_events');
  const list = Array.isArray(res.tf_blocked_events) ? res.tf_blocked_events : [];
  const next = [{ ...entry, timestamp: entry.timestamp || new Date().toISOString() }, ...list].slice(0, MAX_ALERTS);
  await getStorageArea().set({ tf_blocked_events: next });
  return next;
}

export async function getBlockedEvents() {
  const res = await getStorageArea().get('tf_blocked_events');
  return Array.isArray(res.tf_blocked_events) ? res.tf_blocked_events : [];
}

export async function appendEmailAlert(entry) {
  // Never store raw email body
  const sanitized = {
    subjectPreview: String(entry.subjectPreview || 'Email Alert').slice(0, 80),
    prediction: entry.prediction,
    risk_score: entry.risk_score,
    model_version: entry.model_version,
    suspiciousLinkCount: Number(entry.suspiciousLinkCount || 0),
    reasons: Array.isArray(entry.reasons) ? entry.reasons.slice(0, 5) : [],
    timestamp: entry.timestamp || new Date().toISOString(),
  };
  const res = await getStorageArea().get('tf_email_alerts');
  const list = Array.isArray(res.tf_email_alerts) ? res.tf_email_alerts : [];
  const next = [sanitized, ...list].slice(0, MAX_ALERTS);
  await getStorageArea().set({ tf_email_alerts: next });
  return next;
}

export async function getEmailAlerts() {
  const res = await getStorageArea().get('tf_email_alerts');
  return Array.isArray(res.tf_email_alerts) ? res.tf_email_alerts : [];
}

export async function setTabStatus(tabId, statusObj) {
  const res = await getStorageArea().get('tf_tab_status');
  const map = res.tf_tab_status || {};
  map[String(tabId)] = { ...statusObj, updatedAt: new Date().toISOString() };
  await getStorageArea().set({ tf_tab_status: map });
}

export async function getTabStatus(tabId) {
  const res = await getStorageArea().get('tf_tab_status');
  const map = res.tf_tab_status || {};
  return map[String(tabId)] || null;
}

export async function getEmailStats() {
  const res = await getStorageArea().get('tf_email_stats');
  return { ...DEFAULT_EMAIL_STATS, ...(res.tf_email_stats || {}) };
}

export async function incrementEmailStats(deltas = {}) {
  const current = await getEmailStats();
  const next = {
    emailsScanned: current.emailsScanned + Number(deltas.emailsScanned || 0),
    suspiciousEmailsDetected: current.suspiciousEmailsDetected + Number(deltas.suspiciousEmailsDetected || 0),
    emailsMovedToSpam: current.emailsMovedToSpam + Number(deltas.emailsMovedToSpam || 0),
    emailsMovedToTrash: current.emailsMovedToTrash + Number(deltas.emailsMovedToTrash || 0),
    emailScanFailures: current.emailScanFailures + Number(deltas.emailScanFailures || 0),
  };
  await getStorageArea().set({ tf_email_stats: next });
  return next;
}

function sanitizeEmailScanRecord(result) {
  if (!result || typeof result !== 'object') return null;
  // Never store raw email body or snippet persistently
  return {
    messageKey: String(result.messageKey || ''),
    classification: result.classification || 'UNVERIFIED',
    emailClassification: result.emailClassification || 'NOT_SCANNED',
    urlClassification: result.urlClassification || 'NOT_SCANNED',
    scanScope: result.scanScope || 'inbox_preview',
    status: result.status || 'SCANNED',
    senderDisplay: String(result.senderDisplay || '').slice(0, 120),
    senderEmail: String(result.senderEmail || '').slice(0, 120),
    subjectPreview: String(result.subjectPreview || '').slice(0, 120),
    risk_score: result.risk_score ?? null,
    reasons: Array.isArray(result.reasons) ? result.reasons.slice(0, 6) : [],
    suspiciousLinks: Array.isArray(result.suspiciousLinks)
      ? result.suspiciousLinks.slice(0, 10).map((l) => ({
          url: l.url,
          classification: l.classification || l.prediction,
          risk_score: l.risk_score ?? null,
        }))
      : [],
    emailScanningConsent: Boolean(result.emailScanningConsent),
    timestamp: result.timestamp || new Date().toISOString(),
  };
}

export async function getCachedEmailScan(messageKey) {
  if (!messageKey) return null;
  const res = await getStorageArea().get('tf_email_scan_cache');
  const cache = res.tf_email_scan_cache || {};
  const entry = cache[messageKey];
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    delete cache[messageKey];
    await getStorageArea().set({ tf_email_scan_cache: cache });
    return null;
  }
  return entry.result;
}

export async function setCachedEmailScan(messageKey, result, ttlMinutes = 30) {
  if (!messageKey) return;
  const sanitized = sanitizeEmailScanRecord({ ...result, messageKey });
  if (!sanitized) return;
  const res = await getStorageArea().get('tf_email_scan_cache');
  const cache = res.tf_email_scan_cache || {};
  const keys = Object.keys(cache);
  if (keys.length >= MAX_EMAIL_CACHE_ENTRIES) {
    let oldestKey = keys[0];
    for (const k of keys) {
      if ((cache[k]?.cachedAt || 0) < (cache[oldestKey]?.cachedAt || 0)) {
        oldestKey = k;
      }
    }
    delete cache[oldestKey];
  }
  cache[messageKey] = {
    result: sanitized,
    cachedAt: Date.now(),
    expiresAt: Date.now() + ttlMinutes * 60 * 1000,
  };
  await getStorageArea().set({ tf_email_scan_cache: cache });
}

export async function clearAllExtensionData() {
  await getStorageArea().set({
    tf_url_cache: {},
    tf_email_scan_cache: {},
    tf_scan_history: [],
    tf_blocked_events: [],
    tf_email_alerts: [],
    tf_email_stats: { ...DEFAULT_EMAIL_STATS },
    tf_tab_status: {},
  });
}
