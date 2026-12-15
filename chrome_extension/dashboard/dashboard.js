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

const themeBtn = document.getElementById('themeBtn');
const refreshBtn = document.getElementById('refreshBtn');
const healthBadge = document.getElementById('healthBadge');

const backendUrlInput = document.getElementById('backendUrlInput');
const countrySelect = document.getElementById('countrySelect');
const chkVpn = document.getElementById('chkVpn');
const chkProtection = document.getElementById('chkProtection');
const chkUrl = document.getElementById('chkUrl');
const chkBlock = document.getElementById('chkBlock');
const chkBlockGov = document.getElementById('chkBlockGov');
const chkBlockSuspicious = document.getElementById('chkBlockSuspicious');
const chkBlockUnverified = document.getElementById('chkBlockUnverified');
const customDomainInput = document.getElementById('customDomainInput');
const chkCustomSubdomains = document.getElementById('chkCustomSubdomains');
const addCustomDomainBtn = document.getElementById('addCustomDomainBtn');
const customDomainsList = document.getElementById('customDomainsList');
const chkEmailConsent = document.getElementById('chkEmailConsent');
const chkAutoInboxScan = document.getElementById('chkAutoInboxScan');
const chkPreOpenProtection = document.getElementById('chkPreOpenProtection');
const chkEmailWarnings = document.getElementById('chkEmailWarnings');
const chkTelemetry = document.getElementById('chkTelemetry');
const settingsStatus = document.getElementById('settingsStatus');

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme === 'dark' ? 'dark' : 'light');
  themeBtn.textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
}

function addCell(tr, text, className = '') {
  const td = document.createElement('td');
  td.textContent = text;
  if (className) td.className = className;
  tr.appendChild(td);
}

async function loadAll() {
  const settings = await getSettings();
  applyTheme(settings.theme);

  backendUrlInput.value = settings.backendUrl;
  countrySelect.value = settings.countryCode || 'IN';
  chkVpn.checked = Boolean(settings.vpnMode);
  chkProtection.checked = Boolean(settings.protectionEnabled);
  chkUrl.checked = Boolean(settings.urlScanningEnabled);
  chkBlock.checked = Boolean(settings.blockMaliciousLinks);
  if (chkBlockGov) chkBlockGov.checked = Boolean(settings.blockGovernmentRestricted ?? true);
  if (chkBlockSuspicious) chkBlockSuspicious.checked = Boolean(settings.blockSuspiciousSites);
  if (chkBlockUnverified) chkBlockUnverified.checked = Boolean(settings.blockUnverifiedSites);
  chkEmailConsent.checked = Boolean(settings.emailScanningConsent);

  if (customDomainsList) {
    customDomainsList.replaceChildren();
    chrome.runtime.sendMessage({ type: 'TF_GET_DNR_RULES' }, (dnrResp) => {
      const activeRules = !chrome.runtime.lastError && dnrResp?.ok ? dnrResp.data || [] : [];
      const activeByDomain = new Map();
      for (const r of activeRules) {
        try {
          const dom = new URL(r.action?.redirect?.url || '').searchParams.get('custom_domain');
          if (dom) activeByDomain.set(dom, r.id);
        } catch {
          // ignore
        }
      }
      for (const entry of settings.customBlockedDomains || []) {
        const norm = normalizeDomainEntry(entry);
        if (!norm) continue;
        const ruleId = activeByDomain.get(norm.domain);
        const isActive = Boolean(settings.protectionEnabled && ruleId !== undefined);
        const li = document.createElement('li');
        li.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;';
        const lbl = document.createElement('span');
        const dateStr = norm.addedAt ? new Date(norm.addedAt).toLocaleDateString() : '--';
        lbl.textContent = `${norm.domain} (${norm.includeSubdomains ? 'incl. subdomains' : 'exact'}) · ${
          isActive ? `BLOCKED (DNR #${ruleId})` : 'NOT ACTIVE (Rule Missing)'
        } · Added ${dateStr}`;
        const rmBtn = document.createElement('button');
        rmBtn.type = 'button';
        rmBtn.className = 'btn btn-ghost';
        rmBtn.textContent = 'Remove';
        rmBtn.addEventListener('click', async () => {
          const cur = await getSettings();
          const nextList = (cur.customBlockedDomains || []).filter(
            (d) => normalizeDomainEntry(d)?.domain !== norm.domain
          );
          await saveSettings({ customBlockedDomains: nextList });
          chrome.runtime.sendMessage({ type: 'TF_SYNC_BLOCKING_RULES' }, (syncResp) => {
            if (chrome.runtime.lastError || !syncResp?.ok) {
              settingsStatus.textContent = `Removed "${norm.domain}" from list, but DNR sync reported: ${syncResp?.error || 'error'}`;
            } else {
              settingsStatus.textContent = `Removed "${norm.domain}" and verified DNR rule removal.`;
            }
            loadAll();
          });
        });
        li.appendChild(lbl);
        li.appendChild(rmBtn);
        customDomainsList.appendChild(li);
      }
    });
  }
  if (chkAutoInboxScan) chkAutoInboxScan.checked = Boolean(settings.autoInboxScanEnabled);
  if (chkPreOpenProtection) chkPreOpenProtection.checked = Boolean(settings.preOpenProtectionEnabled);
  if (chkEmailWarnings) chkEmailWarnings.checked = Boolean(settings.suspiciousEmailWarningsEnabled);
  chkTelemetry.checked = Boolean(settings.telemetryEnabled);

  const [history, blocked, emails, emailStats] = await Promise.all([
    getScanHistory(),
    getBlockedEvents(),
    getEmailAlerts(),
    getEmailStats(),
  ]);

  document.getElementById('kpiScans').textContent = String(history.length);
  document.getElementById('kpiBlocked').textContent = String(blocked.length);
  document.getElementById('kpiEmail').textContent = String(emails.length);
  document.getElementById('kpiEmailsScanned').textContent = String(emailStats.emailsScanned || 0);
  document.getElementById('kpiEmailsSuspicious').textContent = String(emailStats.suspiciousEmailsDetected || 0);
  document.getElementById('kpiEmailsSpam').textContent = String(emailStats.emailsMovedToSpam || 0);
  document.getElementById('kpiEmailsFailed').textContent = String(emailStats.emailScanFailures || 0);

  chrome.runtime.sendMessage({ type: 'TF_GET_DNR_RULES' }, (resp) => {
    if (chrome.runtime.lastError) {
      document.getElementById('kpiDnr').textContent = '0';
      return;
    }
    document.getElementById('kpiDnr').textContent = resp?.ok ? String(resp.data.length) : '0';
  });

  chrome.runtime.sendMessage({ type: 'TF_GET_HEALTH' }, (resp) => {
    if (chrome.runtime.lastError || !resp?.ok) {
      healthBadge.textContent = 'Backend Unavailable';
      healthBadge.className = 'badge badge-danger';
    } else {
      healthBadge.textContent = `Backend: ${resp.data?.status || 'healthy'}`;
      healthBadge.className = 'badge badge-safe';
    }
  });

  // Blocked table
  const blockedTbody = document.getElementById('blockedTable');
  blockedTbody.replaceChildren();
  for (const b of blocked.slice(0, 25)) {
    const tr = document.createElement('tr');
    addCell(tr, b.url, 'mono');
    addCell(tr, b.prediction);
    addCell(tr, `${Number(b.risk_score ?? 0).toFixed(1)}/100`);
    addCell(tr, new Date(b.timestamp).toLocaleTimeString());
    blockedTbody.appendChild(tr);
  }

  // Email alerts table
  const emailTbody = document.getElementById('emailTable');
  emailTbody.replaceChildren();
  for (const e of emails.slice(0, 25)) {
    const tr = document.createElement('tr');
    addCell(tr, e.subjectPreview);
    addCell(tr, e.prediction);
    addCell(tr, `${Number(e.risk_score ?? 0).toFixed(1)}/100`);
    addCell(tr, String(e.suspiciousLinkCount || 0));
    emailTbody.appendChild(tr);
  }

  // History table
  const histTbody = document.getElementById('historyTable');
  histTbody.replaceChildren();
  for (const h of history.slice(0, 40)) {
    const tr = document.createElement('tr');
    addCell(tr, String(h.module || 'url').toUpperCase());
    addCell(tr, h.url, 'mono');
    addCell(tr, h.prediction);
    addCell(tr, h.risk_score != null ? `${Number(h.risk_score).toFixed(1)}/100` : '--');
    addCell(tr, h.model_version || '--', 'mono');
    addCell(tr, new Date(h.timestamp).toLocaleTimeString());
    histTbody.appendChild(tr);
  }

  // Incidents from unified backend
  const incBox = document.getElementById('incidentsBox');
  chrome.runtime.sendMessage({ type: 'TF_GET_SOC_SUMMARY' }, (resp) => {
    incBox.replaceChildren();
    if (chrome.runtime.lastError || !resp?.ok) {
      incBox.textContent = 'Connect to ThreatFusion backend to view unified incidents.';
      return;
    }
    const list = resp.data?.incidents || [];
    if (list.length === 0) {
      incBox.textContent = 'No unified incidents recorded yet.';
      return;
    }
    for (const inc of list.slice(0, 15)) {
      const div = document.createElement('div');
      div.className = 'inc-item';
      const title = document.createElement('div');
      title.style.fontWeight = '700';
      title.textContent = `${inc.incident_id} · ${inc.severity} (${inc.risk_score}/100)`;
      const desc = document.createElement('div');
      desc.textContent = inc.summary;
      div.appendChild(title);
      div.appendChild(desc);
      incBox.appendChild(div);
    }
  });
}

themeBtn.addEventListener('click', async () => {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  await saveSettings({ theme: next });
});

refreshBtn.addEventListener('click', loadAll);

document.getElementById('saveSettingsBtn').addEventListener('click', async () => {
  await saveSettings({
    backendUrl: backendUrlInput.value.trim() || 'http://127.0.0.1:5000',
    countryCode: countrySelect.value || 'UNKNOWN',
    vpnMode: chkVpn.checked,
    protectionEnabled: chkProtection.checked,
    urlScanningEnabled: chkUrl.checked,
    blockMaliciousLinks: chkBlock.checked,
    blockGovernmentRestricted: chkBlockGov ? chkBlockGov.checked : true,
    blockSuspiciousSites: chkBlockSuspicious ? chkBlockSuspicious.checked : false,
    blockUnverifiedSites: chkBlockUnverified ? chkBlockUnverified.checked : false,
    emailScanningConsent: chkEmailConsent.checked,
    autoInboxScanEnabled: chkAutoInboxScan ? chkAutoInboxScan.checked : true,
    preOpenProtectionEnabled: chkPreOpenProtection ? chkPreOpenProtection.checked : true,
    suspiciousEmailWarningsEnabled: chkEmailWarnings ? chkEmailWarnings.checked : true,
    telemetryEnabled: chkTelemetry.checked,
  });
  settingsStatus.textContent = 'Settings saved successfully.';
  setTimeout(() => { settingsStatus.textContent = ''; }, 3000);
  loadAll();
});

if (addCustomDomainBtn) {
  addCustomDomainBtn.addEventListener('click', async () => {
    const entry = normalizeDomainEntry({
      domain: customDomainInput?.value || '',
      includeSubdomains: Boolean(chkCustomSubdomains?.checked),
    });
    if (!entry) {
      settingsStatus.textContent = 'Enter a valid domain name (e.g., hitv.app).';
      return;
    }
    const cur = await getSettings();
    const filtered = (cur.customBlockedDomains || []).filter(
      (d) => normalizeDomainEntry(d)?.domain !== entry.domain
    );
    await saveSettings({ customBlockedDomains: [...filtered, entry] });
    if (customDomainInput) customDomainInput.value = '';
    chrome.runtime.sendMessage({ type: 'TF_SYNC_BLOCKING_RULES' }, (syncResp) => {
      const installed = !chrome.runtime.lastError && syncResp?.data?.activeCustomDomains?.some((a) => a.domain === entry.domain);
      settingsStatus.textContent = installed
        ? `Added "${entry.domain}" and verified DNR blocking rule is active.`
        : `Saved "${entry.domain}", but DNR rule installation failed: ${syncResp?.error || 'unknown error'}`;
      loadAll();
    });
  });
}

document.getElementById('clearRulesBtn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'TF_CLEAR_DNR_RULES' }, (resp) => {
    if (chrome.runtime.lastError) {
      settingsStatus.textContent = 'Failed to clear rules.';
      return;
    }
    settingsStatus.textContent = resp?.ok ? `Cleared ${resp.data.cleared} dynamic DNR block rule(s).` : 'Failed to clear rules.';
    loadAll();
  });
});

chrome.storage?.onChanged?.addListener?.((changes, areaName) => {
  if (areaName !== 'local') return;
  if (changes.tf_settings?.newValue) {
    const next = changes.tf_settings.newValue;
    if (next.theme) applyTheme(next.theme);
    if (typeof next.protectionEnabled === 'boolean') chkProtection.checked = next.protectionEnabled;
    if (typeof next.emailScanningConsent === 'boolean') chkEmailConsent.checked = next.emailScanningConsent;
    if (typeof next.autoInboxScanEnabled === 'boolean' && chkAutoInboxScan) chkAutoInboxScan.checked = next.autoInboxScanEnabled;
    if (typeof next.preOpenProtectionEnabled === 'boolean' && chkPreOpenProtection) chkPreOpenProtection.checked = next.preOpenProtectionEnabled;
    if (typeof next.suspiciousEmailWarningsEnabled === 'boolean' && chkEmailWarnings) chkEmailWarnings.checked = next.suspiciousEmailWarningsEnabled;
  }
  if (changes.tf_email_stats?.newValue) {
    const stats = changes.tf_email_stats.newValue;
    document.getElementById('kpiEmailsScanned').textContent = String(stats.emailsScanned || 0);
    document.getElementById('kpiEmailsSuspicious').textContent = String(stats.suspiciousEmailsDetected || 0);
    document.getElementById('kpiEmailsSpam').textContent = String(stats.emailsMovedToSpam || 0);
    document.getElementById('kpiEmailsFailed').textContent = String(stats.emailScanFailures || 0);
  }
});

document.getElementById('clearDataBtn').addEventListener('click', async () => {
  await clearAllExtensionData();
  settingsStatus.textContent = 'Cleared local URL cache and extension history.';
  loadAll();
});

loadAll();
