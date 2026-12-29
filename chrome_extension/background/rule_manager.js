/**
 * Central Dynamic Declarative Net Request (DNR) Rule Lifecycle & Synchronization.
 *
 * Single authoritative syncAllBlockingRules() reconciles:
 *  - User-configured custom blocklist domains (highest priority: 2)
 *  - Confirmed MALICIOUS & approved GOVERNMENT_RESTRICTED URLs (priority: 1)
 *  - Temporary policy-permitted "Continue Anyway" allow rules (priority: 3)
 *  - Purging obsolete UNVERIFIED / SUSPICIOUS / expired / deleted rules
 *
 * Reliability notes:
 *  - syncAllBlockingRules() is serialized to prevent concurrent read/modify/write races.
 *  - Temporary allow rules are persisted with expiry metadata in storage so they are
 *    cleaned up on startup/sync even if the MV3 service worker sleeps before setTimeout fires.
 *  - Installed rules are verified via chrome.declarativeNetRequest.getDynamicRules().
 */

import { getSettings, normalizeDomainEntry } from '../services/storage_service.js';
import { EXPECTED_URL_MODEL_VERSION } from '../services/url_analyzer.js';

const MIN_RULE_ID = 1000;
const MAX_RULE_ID = 1999;
const CUSTOM_MIN_RULE_ID = 2000;
const CUSTOM_MAX_RULE_ID = 2499;
const ALLOW_MIN_RULE_ID = 2500;
const ALLOW_MAX_RULE_ID = 2599;
const MAX_DYNAMIC_RULES = 50;
const ALLOW_EXPIRIES_KEY = 'tf_allow_expiries';
const DEFAULT_ALLOW_TTL_MS = 120000;

let _syncQueue = Promise.resolve();

function _enqueueSync(work) {
  const run = _syncQueue.then(work, work);
  _syncQueue = run.catch(() => {});
  return run;
}

function hashKeyToRuleId(key, minId = MIN_RULE_ID, maxId = MAX_RULE_ID) {
  let h = 0;
  for (let i = 0; i < key.length; i += 1) {
    h = (h * 31 + key.charCodeAt(i)) >>> 0;
  }
  const span = Math.max(1, maxId - minId);
  return minId + (h % span);
}

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}


async function _getAllowExpiries() {
  try {
    const res = await chrome.storage.local.get(ALLOW_EXPIRIES_KEY);
    const map = res?.[ALLOW_EXPIRIES_KEY];
    return map && typeof map === 'object' ? { ...map } : {};
  } catch {
    return {};
  }
}

async function _setAllowExpiries(map) {
  try {
    await chrome.storage.local.set({ [ALLOW_EXPIRIES_KEY]: map });
  } catch {
    // Best-effort; sync will still clean orphaned allow rules.
  }
}

function buildWarningRedirectUrl(targetUrl, metadata = {}) {
  const warningParams = new URLSearchParams({
    url: targetUrl,
    classification: metadata.classification || metadata.prediction || 'MALICIOUS',
    prediction: metadata.classification || metadata.prediction || 'MALICIOUS',
    blocking_reason: metadata.blocking_reason || '',
    risk_score: metadata.risk_score != null ? String(metadata.risk_score) : '--',
    model_version: metadata.model_version || EXPECTED_URL_MODEL_VERSION,
    country_code: metadata.applicable_jurisdiction?.country_code || 'UNKNOWN',
    authority: metadata.restriction_details?.authority || '',
    order_reference: metadata.restriction_details?.order_reference || '',
    scope: metadata.restriction_details?.scope || '',
    expires_at: metadata.expires_at || '',
    custom_domain: metadata.custom_domain || '',
    reasons: JSON.stringify(metadata.reasons || []),
    timestamp: metadata.timestamp || new Date().toISOString(),
  });
  return chrome.runtime.getURL('warning/warning.html?' + warningParams.toString());
}
function _isNonCustomRuleValid(rule, expectedModelVersion, activeCountryCode, nowMs) {
  // Allow rules are validated separately against persisted expiry metadata.
  if (rule.id >= ALLOW_MIN_RULE_ID && rule.id < ALLOW_MAX_RULE_ID) {
    return false;
  }
  if (rule.id >= CUSTOM_MIN_RULE_ID && rule.id < CUSTOM_MAX_RULE_ID) {
    return false; // Reconciled separately from settings.customBlockedDomains
  }
  const redirectUrl = rule?.action?.redirect?.url || '';
  try {
    const qIdx = redirectUrl.indexOf('?');
    if (qIdx === -1) return false;
    const params = new URLSearchParams(redirectUrl.slice(qIdx + 1));
    const cls = params.get('classification');
    const ver = params.get('model_version');
    const exp = params.get('expires_at');
    const cc = params.get('country_code');
    if (!['MALICIOUS', 'GOVERNMENT_RESTRICTED'].includes(cls || '')) return false;
    if (expectedModelVersion && ver !== expectedModelVersion) return false;
    if (exp && Number.isFinite(Date.parse(exp)) && nowMs >= Date.parse(exp)) return false;
    if (cls === 'GOVERNMENT_RESTRICTED' && activeCountryCode && cc && cc !== activeCountryCode) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Single authoritative DNR synchronization function.
 * Reads settings & current dynamic rules, removes obsolete rules, installs missing
 * custom-blocklist rules, verifies the resulting installed rule set, and returns
 * a detailed synchronization report.
 */
export async function syncAllBlockingRules(overrideSettings = null) {
  return _enqueueSync(() => _syncAllBlockingRulesImpl(overrideSettings));
}

async function _syncAllBlockingRulesImpl(overrideSettings = null) {
  const settings = overrideSettings || (await getSettings());
  const expectedModelVersion = EXPECTED_URL_MODEL_VERSION;
  const activeCountryCode = settings.countryCode || null;
  const nowMs = Date.now();

  let existing = [];
  try {
    existing = await chrome.declarativeNetRequest.getDynamicRules();
  } catch (err) {
    return {
      ok: false,
      error: err?.message || 'Failed to read dynamic DNR rules.',
      protectionEnabled: Boolean(settings.protectionEnabled),
      installedCount: 0,
      customRuleCount: 0,
      removedCount: 0,
      addedCount: 0,
      activeCustomDomains: [],
      failedDomains: [],
      rules: [],
    };
  }

  const allowExpiries = await _getAllowExpiries();
  let allowExpiriesDirty = false;
  for (const [id, rec] of Object.entries(allowExpiries)) {
    const exp = Number(rec?.expiresAt || 0);
    if (!Number.isFinite(exp) || exp <= nowMs) {
      delete allowExpiries[id];
      allowExpiriesDirty = true;
    }
  }

  if (!settings.protectionEnabled) {
    const allIds = existing.map((r) => r.id);
    if (allIds.length > 0) {
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: allIds });
      } catch (err) {
        if (allowExpiriesDirty) await _setAllowExpiries(allowExpiries);
        return {
          ok: false,
          error: err?.message || 'Failed to clear DNR rules when protection disabled.',
          protectionEnabled: false,
          installedCount: existing.length,
          customRuleCount: 0,
          removedCount: 0,
          addedCount: 0,
          activeCustomDomains: [],
          failedDomains: [],
          rules: existing,
        };
      }
    }
    // Drop all allow expiries when protection is off (rules were cleared).
    if (Object.keys(allowExpiries).length > 0) {
      for (const k of Object.keys(allowExpiries)) delete allowExpiries[k];
      allowExpiriesDirty = true;
    }
    if (allowExpiriesDirty) await _setAllowExpiries(allowExpiries);
    const verified = await chrome.declarativeNetRequest.getDynamicRules().catch(() => []);
    return {
      ok: true,
      protectionEnabled: false,
      installedCount: verified.length,
      customRuleCount: 0,
      removedCount: allIds.length,
      addedCount: 0,
      activeCustomDomains: [],
      failedDomains: [],
      rules: verified,
    };
  }

  const obsoleteIds = [];
  const keptNonCustom = [];
  for (const rule of existing) {
    if (rule.id >= CUSTOM_MIN_RULE_ID && rule.id < CUSTOM_MAX_RULE_ID) {
      obsoleteIds.push(rule.id); // Reconcile custom rules cleanly
      continue;
    }
    if (rule.id >= ALLOW_MIN_RULE_ID && rule.id < ALLOW_MAX_RULE_ID) {
      const rec = allowExpiries[String(rule.id)];
      const exp = Number(rec?.expiresAt || 0);
      if (rec && Number.isFinite(exp) && exp > nowMs) {
        keptNonCustom.push(rule);
      } else {
        obsoleteIds.push(rule.id);
        if (allowExpiries[String(rule.id)]) {
          delete allowExpiries[String(rule.id)];
          allowExpiriesDirty = true;
        }
      }
      continue;
    }
    if (_isNonCustomRuleValid(rule, expectedModelVersion, activeCountryCode, nowMs)) {
      keptNonCustom.push(rule);
    } else {
      obsoleteIds.push(rule.id);
    }
  }

  // Remove expiry records for allow rules that no longer exist.
  const existingAllowIds = new Set(
    existing.filter((r) => r.id >= ALLOW_MIN_RULE_ID && r.id < ALLOW_MAX_RULE_ID).map((r) => String(r.id))
  );
  for (const id of Object.keys(allowExpiries)) {
    if (!existingAllowIds.has(id)) {
      delete allowExpiries[id];
      allowExpiriesDirty = true;
    }
  }

  const normalizedEntries = [];
  const seenDomains = new Set();
  // Custom blocklist is enforced whenever protection is enabled, independent of URL scanning toggle.
  for (const raw of settings.customBlockedDomains || []) {
    const entry = normalizeDomainEntry(raw);
    if (entry && !seenDomains.has(entry.domain)) {
      seenDomains.add(entry.domain);
      normalizedEntries.push(entry);
    }
  }

  const availableSlots = Math.max(0, MAX_DYNAMIC_RULES - keptNonCustom.length);
  const targetEntries = normalizedEntries.slice(0, availableSlots);
  const overflowDomains = normalizedEntries.slice(availableSlots).map((e) => e.domain);
  const usedIds = new Set(keptNonCustom.map((r) => r.id));

  const addRules = targetEntries.map((entry) => {
    let ruleId = hashKeyToRuleId(`custom:${entry.domain}`, CUSTOM_MIN_RULE_ID, CUSTOM_MAX_RULE_ID);
    let attempts = 0;
    const span = Math.max(1, CUSTOM_MAX_RULE_ID - CUSTOM_MIN_RULE_ID);
    while (usedIds.has(ruleId) && attempts < span) {
      ruleId = CUSTOM_MIN_RULE_ID + ((ruleId - CUSTOM_MIN_RULE_ID + 1) % span);
      attempts += 1;
    }
    usedIds.add(ruleId);

    const redirectUrl = buildWarningRedirectUrl(`https://${entry.domain}/`, {
      classification: 'UNVERIFIED',
      blocking_reason: 'USER_CONFIGURED_BLOCKLIST',
      custom_domain: entry.domain,
      reasons: [
        `Domain "${entry.domain}" is on your ThreatFusion AI custom blocked domains list (${entry.includeSubdomains ? 'including subdomains' : 'exact domain only'}).`,
      ],
    });

    const condition = entry.includeSubdomains
      ? { urlFilter: `||${entry.domain}^`, resourceTypes: ['main_frame'] }
      : { regexFilter: `^https?://${escapeRegex(entry.domain)}(?:[:/?#]|$)`, resourceTypes: ['main_frame'] };

    return {
      id: ruleId,
      priority: 2,
      action: { type: 'redirect', redirect: { url: redirectUrl } },
      condition,
    };
  });

  try {
    if (obsoleteIds.length > 0 || addRules.length > 0) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [...new Set(obsoleteIds)],
        addRules,
      });
    }
  } catch (err) {
    if (allowExpiriesDirty) await _setAllowExpiries(allowExpiries);
    const afterErr = await chrome.declarativeNetRequest.getDynamicRules().catch(() => existing);
    return {
      ok: false,
      error: err?.message || 'Failed to update dynamic DNR rules.',
      protectionEnabled: true,
      installedCount: afterErr.length,
      customRuleCount: 0,
      removedCount: 0,
      addedCount: 0,
      activeCustomDomains: [],
      failedDomains: normalizedEntries.map((e) => e.domain),
      rules: afterErr,
    };
  }

  if (allowExpiriesDirty) await _setAllowExpiries(allowExpiries);

  const verifiedRules = await chrome.declarativeNetRequest.getDynamicRules();
  const activeCustomDomains = [];
  for (const r of verifiedRules) {
    if (r.id >= CUSTOM_MIN_RULE_ID && r.id < CUSTOM_MAX_RULE_ID) {
      try {
        const u = new URL(r.action?.redirect?.url || '');
        const dom = u.searchParams.get('custom_domain');
        if (dom) activeCustomDomains.push({ domain: dom, ruleId: r.id, condition: r.condition });
      } catch {
        // ignore malformed
      }
    }
  }

  const activeSet = new Set(activeCustomDomains.map((a) => a.domain));
  const failedDomains = [
    ...overflowDomains,
    ...targetEntries.filter((e) => !activeSet.has(e.domain)).map((e) => e.domain),
  ];

  return {
    ok: failedDomains.length === 0,
    error: failedDomains.length > 0 ? `DNR rule limit (${MAX_DYNAMIC_RULES}) prevented installing: ${failedDomains.join(', ')}` : null,
    protectionEnabled: true,
    installedCount: verifiedRules.length,
    customRuleCount: activeCustomDomains.length,
    removedCount: obsoleteIds.length,
    addedCount: addRules.length,
    activeCustomDomains,
    failedDomains,
    rules: verifiedRules,
  };
}

export async function installDynamicBlockRule(targetUrl, metadata = {}) {
  return _enqueueSync(() => _installDynamicBlockRuleImpl(targetUrl, metadata));
}

async function _installDynamicBlockRuleImpl(targetUrl, metadata = {}) {
  const ruleId = hashKeyToRuleId(targetUrl, MIN_RULE_ID, MAX_RULE_ID);
  const redirectUrl = buildWarningRedirectUrl(targetUrl, metadata);

  const rule = {
    id: ruleId,
    priority: 1,
    action: {
      type: 'redirect',
      redirect: { url: redirectUrl },
    },
    condition: {
      urlFilter: targetUrl,
      resourceTypes: ['main_frame'],
    },
  };

  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeIds = [ruleId];
    if (existing.length >= MAX_DYNAMIC_RULES) {
      const excess = existing
        .filter((r) => r.id !== ruleId && r.id < CUSTOM_MIN_RULE_ID)
        .slice(0, existing.length - MAX_DYNAMIC_RULES + 1)
        .map((r) => r.id);
      removeIds.push(...excess);
    }

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [...new Set(removeIds)],
      addRules: [rule],
    });
    return ruleId;
  } catch {
    return null;
  }
}

export async function installTemporaryAllowRule(rawUrl, ttlMs = DEFAULT_ALLOW_TTL_MS) {
  return _enqueueSync(() => _installTemporaryAllowRuleImpl(rawUrl, ttlMs));
}

async function _installTemporaryAllowRuleImpl(rawUrl, ttlMs = DEFAULT_ALLOW_TTL_MS) {
  let host = '';
  try {
    host = new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return null;
  }
  if (!host) return null;
  const ruleId = hashKeyToRuleId('allow:' + host, ALLOW_MIN_RULE_ID, ALLOW_MAX_RULE_ID);
  const rule = {
    id: ruleId,
    priority: 3,
    action: { type: 'allow' },
    condition: {
      urlFilter: '||' + host + '^',
      resourceTypes: ['main_frame'],
    },
  };
  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [ruleId],
      addRules: [rule],
    });
    const expiries = await _getAllowExpiries();
    expiries[String(ruleId)] = { host, expiresAt: Date.now() + Math.max(1000, Number(ttlMs) || DEFAULT_ALLOW_TTL_MS) };
    await _setAllowExpiries(expiries);

    // Best-effort removal when the service worker is still alive.
    const timer = setTimeout(() => {
      _removeExpiredAllowRule(ruleId).catch(() => {});
    }, Math.max(1000, Number(ttlMs) || DEFAULT_ALLOW_TTL_MS));
    if (timer && typeof timer.unref === 'function') timer.unref();
    return ruleId;
  } catch {
    return null;
  }
}
async function _removeExpiredAllowRule(ruleId) {
  const expiries = await _getAllowExpiries();
  const rec = expiries[String(ruleId)];
  if (rec && Number(rec.expiresAt || 0) > Date.now()) {
    return false;
  }
  try {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [ruleId] });
  } catch {
    // ignore
  }
  if (expiries[String(ruleId)]) {
    delete expiries[String(ruleId)];
    await _setAllowExpiries(expiries);
  }
  return true;
}

export async function pruneExpiredTemporaryAllowRules() {
  return _enqueueSync(async () => {
    const nowMs = Date.now();
    const expiries = await _getAllowExpiries();
    let existing = [];
    try {
      existing = await chrome.declarativeNetRequest.getDynamicRules();
    } catch {
      return 0;
    }
    const allowRules = existing.filter((r) => r.id >= ALLOW_MIN_RULE_ID && r.id < ALLOW_MAX_RULE_ID);
    const removeIds = [];
    let dirty = false;
    for (const rule of allowRules) {
      const rec = expiries[String(rule.id)];
      const exp = Number(rec?.expiresAt || 0);
      if (!rec || !Number.isFinite(exp) || exp <= nowMs) {
        removeIds.push(rule.id);
        if (expiries[String(rule.id)]) {
          delete expiries[String(rule.id)];
          dirty = true;
        }
      }
    }
    for (const [id, rec] of Object.entries(expiries)) {
      const exp = Number(rec?.expiresAt || 0);
      if (!Number.isFinite(exp) || exp <= nowMs) {
        delete expiries[id];
        dirty = true;
      }
    }
    if (removeIds.length > 0) {
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [...new Set(removeIds)] });
      } catch {
        // ignore
      }
    }
    if (dirty) await _setAllowExpiries(expiries);
    return removeIds.length;
  });
}

export async function getDynamicBlockRules() {
  return chrome.declarativeNetRequest.getDynamicRules();
}

export async function clearAllDynamicRules() {
  return _enqueueSync(async () => {
    try {
      const existing = await chrome.declarativeNetRequest.getDynamicRules();
      const ids = existing.map((r) => r.id);
      if (ids.length > 0) {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
      }
      await _setAllowExpiries({});
      return ids.length;
    } catch {
      return 0;
    }
  });
}

// Legacy aliases routed through the single authoritative syncAllBlockingRules()
export async function syncCustomDomainDnrRules(settings = null) {
  const res = await syncAllBlockingRules(settings);
  return res.customRuleCount;
}

export async function cleanupStaleDynamicRules(expectedModelVersion = EXPECTED_URL_MODEL_VERSION, activeCountryCode = null, customBlockedDomains = null) {
  const settings = await getSettings();
  const res = await syncAllBlockingRules({
    ...settings,
    countryCode: activeCountryCode ?? settings.countryCode,
    customBlockedDomains: customBlockedDomains ?? settings.customBlockedDomains,
  });
  return res.removedCount;
}








