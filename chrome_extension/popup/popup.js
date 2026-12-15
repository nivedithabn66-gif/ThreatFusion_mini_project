import { getBlockedEvents, getSettings, saveSettings } from '../services/storage_service.js';

const themeToggle = document.getElementById('themeToggle');
const protectionToggle = document.getElementById('protectionToggle');
const backendPill = document.getElementById('backendPill');
const currentUrlEl = document.getElementById('currentUrl');
const predictionEl = document.getElementById('predictionValue');
const riskEl = document.getElementById('riskValue');
const reasonsBox = document.getElementById('reasonsBox');
const rescanBtn = document.getElementById('rescanBtn');
const openDashboardBtn = document.getElementById('openDashboardBtn');
const recentAlertsList = document.getElementById('recentAlertsList');

let activeTab = null;

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme === 'dark' ? 'dark' : 'light');
  themeToggle.textContent = theme === 'dark' ? 'Light' : 'Dark';
}

function renderTabPrediction(data) {
  if (!data) {
    predictionEl.textContent = 'NOT SCANNED';
    riskEl.textContent = '--';
    reasonsBox.textContent = 'Click Rescan Current Site to analyze this URL.';
    return;
  }
  predictionEl.textContent = data.prediction || 'NOT SCANNED';
  riskEl.textContent = data.risk_score !== null && data.risk_score !== undefined ? `${Number(data.risk_score).toFixed(1)}/100` : '--';

  const isThreat = ['PHISHING', 'MALICIOUS', 'ATTACK'].includes(String(data.prediction).toUpperCase());
  predictionEl.style.color = isThreat
    ? 'var(--danger)'
    : data.prediction === 'BENIGN'
    ? 'var(--safe)'
    : 'var(--warn)';

  const reasons = Array.isArray(data.reasons) ? data.reasons : [];
  reasonsBox.textContent = reasons.length > 0 ? reasons.slice(0, 2).join(' · ') : 'No suspicious indicators detected.';
}

async function init() {
  const settings = await getSettings();
  applyTheme(settings.theme);
  protectionToggle.checked = Boolean(settings.protectionEnabled);

  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTab = tabs[0] || null;
  currentUrlEl.textContent = activeTab?.url || 'No active URL';

  chrome.runtime.sendMessage({ type: 'TF_GET_HEALTH' }, (resp) => {
    if (chrome.runtime.lastError || !resp?.ok) {
      backendPill.textContent = 'Backend Offline';
      backendPill.className = 'pill pill-danger';
    } else {
      backendPill.textContent = `Backend: ${resp.data?.status || 'healthy'}`;
      backendPill.className = 'pill pill-safe';
    }
  });

  if (activeTab?.id !== undefined) {
    chrome.runtime.sendMessage({ type: 'TF_GET_TAB_STATUS', tabId: activeTab.id }, (resp) => {
      if (resp?.ok) renderTabPrediction(resp.data);
    });
  }

  const blocked = await getBlockedEvents();
  if (blocked.length > 0) {
    recentAlertsList.innerHTML = '';
    for (const item of blocked.slice(0, 5)) {
      const li = document.createElement('li');
      li.textContent = `${item.prediction} (${Number(item.risk_score ?? 0).toFixed(0)}/100) — ${item.url}`;
      recentAlertsList.appendChild(li);
    }
  }
}

themeToggle.addEventListener('click', async () => {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  await saveSettings({ theme: next });
});

protectionToggle.addEventListener('change', async () => {
  await saveSettings({ protectionEnabled: protectionToggle.checked });
});

rescanBtn.addEventListener('click', () => {
  if (!activeTab?.url) return;
  rescanBtn.disabled = true;
  rescanBtn.textContent = 'Scanning...';
  chrome.runtime.sendMessage(
    { type: 'TF_SCAN_URL', url: activeTab.url, tabId: activeTab.id, includeExplanation: true, actionType: 'popup_rescan' },
    (resp) => {
      rescanBtn.disabled = false;
      rescanBtn.textContent = 'Rescan Current Site';
      if (resp?.ok) {
        renderTabPrediction(resp.data);
      } else {
        renderTabPrediction({ prediction: 'NOT_SCANNED', reasons: [resp?.error || 'Backend unavailable'] });
      }
    }
  );
});

openDashboardBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/dashboard.html') });
});

init();
