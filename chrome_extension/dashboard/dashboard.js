import {
  clearAllExtensionData,
  getBlockedEvents,
  getEmailAlerts,
  getEmailStats,
  getScanHistory,
  getSettings,
  normalizeDomainEntry,
  saveSettings,
} from '../services/storage_service.js';

/* =========================================================
   DOM ELEMENTS
========================================================= */

const $ = (id) => document.getElementById(id);

const themeBtn = $('themeBtn');
const refreshBtn = $('refreshBtn');
const healthBadge = $('healthBadge');

const backendUrlInput = $('backendUrlInput');
const countrySelect = $('countrySelect');

const chkVpn = $('chkVpn');
const chkProtection = $('chkProtection');
const chkUrl = $('chkUrl');
const chkBlock = $('chkBlock');

const chkBlockGov = $('chkBlockGov');
const chkBlockSuspicious = $('chkBlockSuspicious');
const chkBlockUnverified = $('chkBlockUnverified');

const customDomainInput = $('customDomainInput');
const chkCustomSubdomains = $('chkCustomSubdomains');
const addCustomDomainBtn = $('addCustomDomainBtn');
const customDomainsList = $('customDomainsList');

const chkEmailConsent = $('chkEmailConsent');
const chkAutoInboxScan = $('chkAutoInboxScan');
const chkPreOpenProtection = $('chkPreOpenProtection');
const chkEmailWarnings = $('chkEmailWarnings');
const chkTelemetry = $('chkTelemetry');

const settingsStatus = $('settingsStatus');

let dashboardLoading = false;

/* =========================================================
   GENERAL HELPERS
========================================================= */

function setStatus(message, type = 'info') {
  if (!settingsStatus) return;

  settingsStatus.textContent = message;
  settingsStatus.dataset.status = type;
}

function setText(id, value) {
  const element = $(id);

  if (element) {
    element.textContent = String(value ?? '');
  }
}

function applyTheme(theme) {
  const selectedTheme = theme === 'dark' ? 'dark' : 'light';

  document.documentElement.setAttribute(
    'data-theme',
    selectedTheme
  );

  if (themeBtn) {
    themeBtn.textContent =
      selectedTheme === 'dark' ? 'Light Mode' : 'Dark Mode';
  }
}

function addCell(row, value, className = '') {
  const cell = document.createElement('td');

  cell.textContent = String(value ?? '');

  if (className) {
    cell.className = className;
  }

  row.appendChild(cell);
}

function formatRisk(value) {
  const risk = Number(value);

  return Number.isFinite(risk)
    ? `${risk.toFixed(1)}/100`
    : '--';
}

function formatTime(value) {
  if (!value) return '--';

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? '--'
    : date.toLocaleTimeString();
}

function formatDate(value) {
  if (!value) return '--';

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? '--'
    : date.toLocaleDateString();
}

/* =========================================================
   CHROME RUNTIME MESSAGES
========================================================= */

async function httpFallbackMessage(message) {
  const settings = await getSettings().catch(() => ({}));
  const baseUrl = String(settings.backendUrl || 'http://127.0.0.1:5000').replace(/\/+$/, '');
  if (message?.type === 'TF_GET_HEALTH' || message?.type === 'TF_HEALTH_CHECK') {
    const res = await fetch(`${baseUrl}/api/health`);
    const data = await res.json();
    return { ok: res.ok, data };
  }
  if (message?.type === 'TF_GET_SOC_SUMMARY') {
    const [incRes, ovRes, emailRes] = await Promise.all([
      fetch(`${baseUrl}/api/intelligence/incidents`).catch(() => null),
      fetch(`${baseUrl}/api/intelligence/overview`).catch(() => null),
      fetch(`${baseUrl}/api/extension/email-monitoring`).catch(() => null),
    ]);
    const incData = incRes ? await incRes.json().catch(() => ({})) : {};
    const ovData = ovRes ? await ovRes.json().catch(() => ({})) : {};
    const emailData = emailRes ? await emailRes.json().catch(() => ({})) : {};
    return {
      ok: true,
      data: {
        incidents: incData.incidents || [],
        overview: ovData,
        emailMonitoring: emailData,
      },
    };
  }
  if (message?.type === 'TF_GET_DNR_RULES') {
    return { ok: true, data: [] };
  }
  if (message?.type === 'TF_SYNC_BLOCKING_RULES') {
    return { ok: true, data: { synced: false, reason: 'Web preview mode' } };
  }
  return { ok: false, error: 'Action requires Chrome extension runtime.' };
}

function sendRuntimeMessage(message) {
  return new Promise((resolve, reject) => {
    if (typeof chrome === 'undefined' || !chrome?.runtime?.sendMessage) {
      httpFallbackMessage(message).then(resolve).catch(reject);
      return;
    }

    chrome.runtime.sendMessage(message, (response) => {
      const runtimeError = chrome.runtime.lastError;

      if (runtimeError) {
        reject(new Error(runtimeError.message));
        return;
      }

      if (!response) {
        reject(new Error('No response received from background service.'));
        return;
      }

      resolve(response);
    });
  });
}

async function requestDnrRules() {
  const response = await sendRuntimeMessage({
    type: 'TF_GET_DNR_RULES',
  });

  if (!response?.ok) {
    throw new Error(
      response?.error || 'Unable to retrieve DNR rules.'
    );
  }

  if (Array.isArray(response.data)) {
    return response.data;
  }

  if (Array.isArray(response.data?.rules)) {
    return response.data.rules;
  }

  return [];
}

async function synchronizeDnrRules() {
  const response = await sendRuntimeMessage({
    type: 'TF_SYNC_BLOCKING_RULES',
  });

  if (!response?.ok) {
    throw new Error(
      response?.error || 'DNR synchronization failed.'
    );
  }

  return response;
}

/* =========================================================
   DNR CUSTOM DOMAIN VERIFICATION
========================================================= */

function domainHasActiveRule(domain, rules) {
  const normalizedDomain = String(domain || '')
    .trim()
    .toLowerCase();

  if (!normalizedDomain) return false;

  return rules.some((rule) => {
    const urlFilter = String(
      rule.condition?.urlFilter || ''
    ).toLowerCase();

    const redirectUrl = String(
      rule.action?.redirect?.url || ''
    ).toLowerCase();

    const customDomain = (() => {
      try {
        return new URL(redirectUrl)
          .searchParams
          .get('custom_domain')
          ?.toLowerCase();
      } catch {
        return null;
      }
    })();

    return (
      customDomain === normalizedDomain ||
      urlFilter === `||${normalizedDomain}^`
    );
  });
}

function getActiveCustomRuleCount(rules, settings) {
  if (!settings.protectionEnabled) return 0;

  const domains = (settings.customBlockedDomains || [])
    .map(normalizeDomainEntry)
    .filter(Boolean);

  return domains.filter((entry) =>
    domainHasActiveRule(entry.domain, rules)
  ).length;
}

/* =========================================================
   CUSTOM BLOCKLIST DISPLAY
========================================================= */

async function loadCustomDomains(settings) {
  if (!customDomainsList) return;

  customDomainsList.replaceChildren();

  let activeRules = [];

  try {
    activeRules = await requestDnrRules();
  } catch (error) {
    console.error('DNR rule retrieval failed:', error);
  }

  const entries = (settings.customBlockedDomains || [])
    .map(normalizeDomainEntry)
    .filter(Boolean);

  if (entries.length === 0) {
    const empty = document.createElement('li');

    empty.textContent = 'No custom blocked domains added yet.';

    customDomainsList.appendChild(empty);
    return;
  }

  for (const entry of entries) {
    const isActive =
      Boolean(settings.protectionEnabled) &&
      domainHasActiveRule(entry.domain, activeRules);

    const li = document.createElement('li');

    li.style.cssText = [
      'display:flex',
      'align-items:center',
      'justify-content:space-between',
      'gap:12px',
      'margin-bottom:8px',
      'flex-wrap:wrap',
    ].join(';');

    const label = document.createElement('span');

    label.textContent =
      `${entry.domain} ` +
      `(${entry.includeSubdomains ? 'including subdomains' : 'exact domain'}) · ` +
      `${isActive ? 'BLOCKING ACTIVE' : 'NOT ACTIVE'} · ` +
      `Added ${formatDate(entry.addedAt)}`;

    const removeButton = document.createElement('button');

    removeButton.type = 'button';
    removeButton.className = 'btn btn-ghost';
    removeButton.textContent = 'Remove';

    removeButton.addEventListener('click', async () => {
      removeButton.disabled = true;

      try {
        const current = await getSettings();

        const updatedDomains = (
          current.customBlockedDomains || []
        ).filter((item) => {
          const normalized = normalizeDomainEntry(item);

          return normalized?.domain !== entry.domain;
        });

        await saveSettings({
          customBlockedDomains: updatedDomains,
        });

        await synchronizeDnrRules();

        setStatus(
          `Removed "${entry.domain}" and synchronized blocking rules.`,
          'success'
        );

      } catch (error) {
        console.error('Domain removal failed:', error);

        setStatus(
          `Failed to remove domain: ${error.message}`,
          'error'
        );

      } finally {
        await loadAll();
      }
    });

    li.appendChild(label);
    li.appendChild(removeButton);

    customDomainsList.appendChild(li);
  }
}

/* =========================================================
   TABLE RENDERING
========================================================= */

function renderBlockedEvents(events) {
  const tbody = $('blockedTable');

  if (!tbody) return;

  tbody.replaceChildren();

  for (const event of events.slice(0, 25)) {
    const row = document.createElement('tr');

    addCell(row, event.url, 'mono');
    addCell(row, event.prediction);

    addCell(row, formatRisk(event.risk_score));

    addCell(row, formatTime(event.timestamp));

    tbody.appendChild(row);
  }
}

function renderEmailAlerts(emails) {
  const tbody = $('emailTable');

  if (!tbody) return;

  tbody.replaceChildren();

  for (const email of emails.slice(0, 25)) {
    const row = document.createElement('tr');

    addCell(row, email.subjectPreview);
    addCell(row, email.prediction);

    addCell(row, formatRisk(email.risk_score));

    addCell(
      row,
      Number(email.suspiciousLinkCount || 0)
    );

    tbody.appendChild(row);
  }
}

function renderScanHistory(history) {
  const tbody = $('historyTable');

  if (!tbody) return;

  tbody.replaceChildren();

  for (const item of history.slice(0, 40)) {
    const row = document.createElement('tr');

    addCell(
      row,
      String(item.module || 'url').toUpperCase()
    );

    addCell(row, item.url, 'mono');
    addCell(row, item.prediction);

    addCell(row, formatRisk(item.risk_score));

    addCell(row, item.model_version || '--', 'mono');

    addCell(row, formatTime(item.timestamp));

    tbody.appendChild(row);
  }
}

/* =========================================================
   KPI DATA
========================================================= */

function renderKpis(history, blocked, emails, emailStats) {
  setText('kpiScans', history.length);
  setText('kpiBlocked', blocked.length);
  setText('kpiEmail', emails.length);

  setText(
    'kpiEmailsScanned',
    emailStats.emailsScanned || 0
  );

  setText(
    'kpiEmailsSuspicious',
    emailStats.suspiciousEmailsDetected || 0
  );

  setText(
    'kpiEmailsSpam',
    emailStats.emailsMovedToSpam || 0
  );

  setText(
    'kpiEmailsFailed',
    emailStats.emailScanFailures || 0
  );
}

/* =========================================================
   BACKEND HEALTH
========================================================= */

async function loadBackendHealth() {
  if (!healthBadge) return;

  try {
    const response = await sendRuntimeMessage({
      type: 'TF_GET_HEALTH',
    });

    if (!response?.ok) {
      throw new Error(
        response?.error || 'Backend unavailable.'
      );
    }

    healthBadge.textContent =
      `Backend: ${response.data?.status || 'healthy'}`;

    healthBadge.className = 'badge badge-safe';

  } catch (error) {
    healthBadge.textContent = 'Backend Unavailable';
    healthBadge.className = 'badge badge-danger';

    console.warn('Backend health check failed:', error.message);
  }
}

/* =========================================================
   DNR KPI
========================================================= */

async function loadDnrKpi(settings) {
  try {
    const rules = await requestDnrRules();

    setText('kpiDnr', rules.length);

    const activeCustomCount = getActiveCustomRuleCount(
      rules,
      settings
    );

    setText('kpiCustomDnr', activeCustomCount);

  } catch (error) {
    console.error('Unable to load DNR statistics:', error);

    setText('kpiDnr', 'Unavailable');
    setText('kpiCustomDnr', 'Unavailable');
  }
}

/* =========================================================
   SOC INCIDENTS
========================================================= */

async function loadSocIncidents() {
  const box = $('incidentsBox');

  if (!box) return;

  box.replaceChildren();

  try {
    const response = await sendRuntimeMessage({
      type: 'TF_GET_SOC_SUMMARY',
    });

    if (!response?.ok) {
      box.textContent =
        'Connect to the ThreatFusion backend to view unified incidents.';

      return;
    }

    if (typeof chrome === 'undefined' || !chrome?.runtime?.sendMessage) {
      const ov = response.data?.overview || {};
      const em = response.data?.emailMonitoring || {};
      const emSummary = em.summary || em;
      if (ov.total_events != null) setText('kpiTotalScans', ov.total_events);
      if (ov.threat_events != null) setText('kpiBlocked', ov.threat_events);
      if (emSummary.emails_scanned != null) setText('kpiEmailsScanned', emSummary.emails_scanned);
      if (emSummary.suspicious_detected != null) setText('kpiSuspiciousEmails', emSummary.suspicious_detected);
      if (emSummary.moved_to_spam != null) setText('kpiMovedToSpam', emSummary.moved_to_spam);
      if (emSummary.emails_scanned != null) setText('kpiEmailAlerts', emSummary.suspicious_detected || 0);
    }

    const incidents = response.data?.incidents || [];

    if (!Array.isArray(incidents) || incidents.length === 0) {
      box.textContent = 'No unified incidents recorded yet.';
      return;
    }

    for (const incident of incidents.slice(0, 15)) {
      const container = document.createElement('div');

      container.className = 'inc-item';

      const title = document.createElement('div');

      title.style.fontWeight = '700';

      title.textContent =
        `${incident.incident_id || 'Incident'} · ` +
        `${incident.severity || 'UNKNOWN'} ` +
        `(${incident.risk_score ?? '--'}/100)`;

      const description = document.createElement('div');

      description.textContent =
        incident.summary || 'No description available.';

      container.appendChild(title);
      container.appendChild(description);

      box.appendChild(container);
    }

  } catch (error) {
    console.error('SOC incident retrieval failed:', error);

    box.textContent = 'Unable to retrieve unified incidents.';
  }
}

/* =========================================================
   LOAD SETTINGS INTO UI
========================================================= */

function populateSettings(settings) {
  if (backendUrlInput) {
    backendUrlInput.value = settings.backendUrl || '';
  }

  if (countrySelect) {
    countrySelect.value = settings.countryCode || 'IN';
  }

  if (chkVpn) {
    chkVpn.checked = Boolean(settings.vpnMode);
  }

  if (chkProtection) {
    chkProtection.checked = Boolean(settings.protectionEnabled);
  }

  if (chkUrl) {
    chkUrl.checked = Boolean(settings.urlScanningEnabled);
  }

  if (chkBlock) {
    chkBlock.checked = Boolean(settings.blockMaliciousLinks);
  }

  if (chkBlockGov) {
    chkBlockGov.checked = Boolean(
      settings.blockGovernmentRestricted ?? true
    );
  }

  if (chkBlockSuspicious) {
    chkBlockSuspicious.checked = Boolean(
      settings.blockSuspiciousSites
    );
  }

  if (chkBlockUnverified) {
    chkBlockUnverified.checked = Boolean(
      settings.blockUnverifiedSites
    );
  }

  if (chkEmailConsent) {
    chkEmailConsent.checked = Boolean(
      settings.emailScanningConsent
    );
  }

  if (chkAutoInboxScan) {
    chkAutoInboxScan.checked = Boolean(
      settings.autoInboxScanEnabled
    );
  }

  if (chkPreOpenProtection) {
    chkPreOpenProtection.checked = Boolean(
      settings.preOpenProtectionEnabled
    );
  }

  if (chkEmailWarnings) {
    chkEmailWarnings.checked = Boolean(
      settings.suspiciousEmailWarningsEnabled
    );
  }

  if (chkTelemetry) {
    chkTelemetry.checked = Boolean(settings.telemetryEnabled);
  }
}

/* =========================================================
   MAIN DASHBOARD LOAD
========================================================= */

async function loadAll() {
  if (dashboardLoading) return;

  dashboardLoading = true;

  try {
    const settings = await getSettings();

    applyTheme(settings.theme);
    populateSettings(settings);

    const [
      history,
      blocked,
      emails,
      emailStats,
    ] = await Promise.all([
      getScanHistory(),
      getBlockedEvents(),
      getEmailAlerts(),
      getEmailStats(),
    ]);

    renderKpis(
      history || [],
      blocked || [],
      emails || [],
      emailStats || {}
    );

    renderBlockedEvents(blocked || []);
    renderEmailAlerts(emails || []);
    renderScanHistory(history || []);

    await Promise.all([
      loadCustomDomains(settings),
      loadDnrKpi(settings),
      loadBackendHealth(),
      loadSocIncidents(),
    ]);

  } catch (error) {
    console.error('Dashboard loading failed:', error);

    setStatus(
      `Dashboard loading error: ${error.message}`,
      'error'
    );

  } finally {
    dashboardLoading = false;
  }
}

/* =========================================================
   THEME TOGGLE
========================================================= */

themeBtn?.addEventListener('click', async () => {
  try {
    const current =
      document.documentElement.getAttribute('data-theme');

    const next = current === 'dark' ? 'light' : 'dark';

    applyTheme(next);

    await saveSettings({
      theme: next,
    });

  } catch (error) {
    console.error('Theme update failed:', error);

    setStatus(
      `Unable to update theme: ${error.message}`,
      'error'
    );
  }
});

/* =========================================================
   REFRESH BUTTON
========================================================= */

refreshBtn?.addEventListener('click', async () => {
  refreshBtn.disabled = true;

  try {
    await loadAll();
  } finally {
    refreshBtn.disabled = false;
  }
});

/* =========================================================
   SAVE SETTINGS
========================================================= */

$('saveSettingsBtn')?.addEventListener(
  'click',
  async () => {
    const saveButton = $('saveSettingsBtn');

    if (saveButton) {
      saveButton.disabled = true;
    }

    try {
      await saveSettings({
        backendUrl:
          backendUrlInput?.value.trim() ||
          'http://127.0.0.1:5000',

        countryCode:
          countrySelect?.value || 'UNKNOWN',

        vpnMode: Boolean(chkVpn?.checked),

        protectionEnabled:
          Boolean(chkProtection?.checked),

        urlScanningEnabled:
          Boolean(chkUrl?.checked),

        blockMaliciousLinks:
          Boolean(chkBlock?.checked),

        blockGovernmentRestricted:
          chkBlockGov ? chkBlockGov.checked : true,

        blockSuspiciousSites:
          chkBlockSuspicious
            ? chkBlockSuspicious.checked
            : false,

        blockUnverifiedSites:
          chkBlockUnverified
            ? chkBlockUnverified.checked
            : false,

        emailScanningConsent:
          Boolean(chkEmailConsent?.checked),

        autoInboxScanEnabled:
          chkAutoInboxScan
            ? chkAutoInboxScan.checked
            : true,

        preOpenProtectionEnabled:
          chkPreOpenProtection
            ? chkPreOpenProtection.checked
            : true,

        suspiciousEmailWarningsEnabled:
          chkEmailWarnings
            ? chkEmailWarnings.checked
            : true,

        telemetryEnabled:
          Boolean(chkTelemetry?.checked),
      });

      await synchronizeDnrRules();

      setStatus(
        'Settings saved and blocking rules synchronized.',
        'success'
      );

      await loadAll();

    } catch (error) {
      console.error('Settings save failed:', error);

      setStatus(
        `Settings error: ${error.message}`,
        'error'
      );

    } finally {
      if (saveButton) {
        saveButton.disabled = false;
      }
    }
  }
);

/* =========================================================
   ADD CUSTOM BLOCKED DOMAIN
========================================================= */

addCustomDomainBtn?.addEventListener(
  'click',
  async () => {
    const entry = normalizeDomainEntry({
      domain: customDomainInput?.value || '',

      includeSubdomains: Boolean(
        chkCustomSubdomains?.checked
      ),
    });

    if (!entry) {
      setStatus(
        'Enter a valid domain name, for example hitv.app.',
        'error'
      );

      return;
    }

    addCustomDomainBtn.disabled = true;

    try {
      const current = await getSettings();

      const existingDomains = (
        current.customBlockedDomains || []
      ).filter((item) => {
        const normalized = normalizeDomainEntry(item);

        return normalized?.domain !== entry.domain;
      });

      await saveSettings({
        customBlockedDomains: [
          ...existingDomains,
          entry,
        ],
      });

      const syncResponse = await synchronizeDnrRules();

      const rules = await requestDnrRules();

      const isActive =
        Boolean(current.protectionEnabled) &&
        domainHasActiveRule(entry.domain, rules);

      if (customDomainInput) {
        customDomainInput.value = '';
      }

      if (isActive) {
        setStatus(
          `Added "${entry.domain}". Its DNR blocking rule is active.`,
          'success'
        );

      } else {
        setStatus(
          `Saved "${entry.domain}", but no active DNR rule was found. Check protection status and background service logs.`,
          'error'
        );
      }

      console.info(
        'Custom domain synchronization response:',
        syncResponse
      );

      await loadAll();

    } catch (error) {
      console.error('Custom domain addition failed:', error);

      setStatus(
        `Failed to add domain: ${error.message}`,
        'error'
      );

    } finally {
      addCustomDomainBtn.disabled = false;
    }
  }
);

/* =========================================================
   CLEAR AND RE-SYNCHRONIZE DNR RULES
========================================================= */

const clearRulesBtn = $('clearRulesBtn');

clearRulesBtn?.addEventListener(
  'click',
  async () => {
    clearRulesBtn.disabled = true;

    setStatus(
      'Clearing and synchronizing dynamic rules...',
      'info'
    );

    try {
      const clearResponse = await sendRuntimeMessage({
        type: 'TF_CLEAR_DNR_RULES',
      });

      if (!clearResponse?.ok) {
        throw new Error(
          clearResponse?.error ||
          'Failed to clear dynamic rules.'
        );
      }

      const clearedCount = Number(
        clearResponse.data?.cleared ??
        clearResponse.data?.clearedCount ??
        0
      );

      await synchronizeDnrRules();

      const settings = await getSettings();
      const rules = await requestDnrRules();

      const activeCustomCount = getActiveCustomRuleCount(
        rules,
        settings
      );

      setStatus(
        `Cleared ${clearedCount} dynamic rule(s). ` +
        `Re-synchronized ${activeCustomCount} custom blocklist rule(s).`,
        'success'
      );

    } catch (error) {
      console.error('DNR operation failed:', error);

      setStatus(
        `DNR operation failed: ${error.message}`,
        'error'
      );

    } finally {
      clearRulesBtn.disabled = false;

      await loadAll();
    }
  }
);

/* =========================================================
   STORAGE CHANGE LISTENER
========================================================= */

if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener(
    (changes, areaName) => {
      if (areaName !== 'local') return;

      if (changes.tf_settings?.newValue) {
        const settings = changes.tf_settings.newValue;

        if (settings.theme) {
          applyTheme(settings.theme);
        }

        if (
          typeof settings.protectionEnabled === 'boolean' &&
          chkProtection
        ) {
          chkProtection.checked =
            settings.protectionEnabled;
        }

        if (
          typeof settings.emailScanningConsent === 'boolean' &&
          chkEmailConsent
        ) {
          chkEmailConsent.checked =
            settings.emailScanningConsent;
        }

        if (
          typeof settings.autoInboxScanEnabled === 'boolean' &&
          chkAutoInboxScan
        ) {
          chkAutoInboxScan.checked =
            settings.autoInboxScanEnabled;
        }

        if (
          typeof settings.preOpenProtectionEnabled === 'boolean' &&
          chkPreOpenProtection
        ) {
          chkPreOpenProtection.checked =
            settings.preOpenProtectionEnabled;
        }

        if (
          typeof settings.suspiciousEmailWarningsEnabled === 'boolean' &&
          chkEmailWarnings
        ) {
          chkEmailWarnings.checked =
            settings.suspiciousEmailWarningsEnabled;
        }

        // Refresh blocklist display when its settings change.
        if (
          changes.tf_settings.oldValue?.customBlockedDomains !==
          settings.customBlockedDomains ||
          changes.tf_settings.oldValue?.protectionEnabled !==
          settings.protectionEnabled
        ) {
          loadAll();
        }
      }

      if (changes.tf_email_stats?.newValue) {
        const stats = changes.tf_email_stats.newValue;

        setText(
          'kpiEmailsScanned',
          stats.emailsScanned || 0
        );

        setText(
          'kpiEmailsSuspicious',
          stats.suspiciousEmailsDetected || 0
        );

        setText(
          'kpiEmailsSpam',
          stats.emailsMovedToSpam || 0
        );

        setText(
          'kpiEmailsFailed',
          stats.emailScanFailures || 0
        );
      }
    }
  );
}

/* =========================================================
   CLEAR EXTENSION DATA
========================================================= */

$('clearDataBtn')?.addEventListener(
  'click',
  async () => {
    const confirmed = window.confirm(
      'Clear local extension history and cached data?'
    );

    if (!confirmed) return;

    try {
      await clearAllExtensionData();

      setStatus(
        'Local extension data cleared.',
        'success'
      );

      await loadAll();

    } catch (error) {
      console.error('Clear extension data failed:', error);

      setStatus(
        `Failed to clear extension data: ${error.message}`,
        'error'
      );
    }
  }
);

/* =========================================================
   INITIALIZATION
========================================================= */

document.addEventListener('DOMContentLoaded', () => {
  loadAll();
});

// Also initialize when this module is loaded after DOM parsing.
if (document.readyState !== 'loading') {
  loadAll();
}
