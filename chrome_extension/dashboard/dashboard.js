import {
  clearAllExtensionData,
  getBlockedEvents,
  getEmailAlerts,
  getScanHistory,
  getSettings,
  saveSettings,
} from '../services/storage_service.js';

const themeBtn = document.getElementById('themeBtn');
const refreshBtn = document.getElementById('refreshBtn');
const healthBadge = document.getElementById('healthBadge');

const backendUrlInput = document.getElementById('backendUrlInput');
const apiKeyInput = document.getElementById('apiKeyInput');
const chkProtection = document.getElementById('chkProtection');
const chkUrl = document.getElementById('chkUrl');
const chkBlock = document.getElementById('chkBlock');
const chkEmailConsent = document.getElementById('chkEmailConsent');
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
  apiKeyInput.value = settings.apiKey || '';
  chkProtection.checked = Boolean(settings.protectionEnabled);
  chkUrl.checked = Boolean(settings.urlScanningEnabled);
  chkBlock.checked = Boolean(settings.blockMaliciousLinks);
  chkEmailConsent.checked = Boolean(settings.emailScanningConsent);
  chkTelemetry.checked = Boolean(settings.telemetryEnabled);

  const [history, blocked, emails] = await Promise.all([
    getScanHistory(),
    getBlockedEvents(),
    getEmailAlerts(),
  ]);

  document.getElementById('kpiScans').textContent = String(history.length);
  document.getElementById('kpiBlocked').textContent = String(blocked.length);
  document.getElementById('kpiEmail').textContent = String(emails.length);

  chrome.runtime.sendMessage({ type: 'TF_GET_DNR_RULES' }, (resp) => {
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
  blockedTbody.innerHTML = '';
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
  emailTbody.innerHTML = '';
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
  histTbody.innerHTML = '';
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
    incBox.innerHTML = '';
    if (!resp?.ok) {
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
    apiKey: apiKeyInput.value.trim(),
    protectionEnabled: chkProtection.checked,
    urlScanningEnabled: chkUrl.checked,
    blockMaliciousLinks: chkBlock.checked,
    emailScanningConsent: chkEmailConsent.checked,
    telemetryEnabled: chkTelemetry.checked,
  });
  settingsStatus.textContent = 'Settings saved successfully.';
  setTimeout(() => { settingsStatus.textContent = ''; }, 3000);
  loadAll();
});

document.getElementById('clearRulesBtn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'TF_CLEAR_DNR_RULES' }, (resp) => {
    settingsStatus.textContent = resp?.ok ? `Cleared ${resp.data.cleared} dynamic DNR block rule(s).` : 'Failed to clear rules.';
    loadAll();
  });
});

document.getElementById('clearDataBtn').addEventListener('click', async () => {
  await clearAllExtensionData();
  settingsStatus.textContent = 'Cleared local URL cache and extension history.';
  loadAll();
});

loadAll();
