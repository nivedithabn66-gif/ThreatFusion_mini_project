import { getBlockedEvents, getEmailStats, getSettings, saveSettings } from '../services/storage_service.js';

const themeToggle = document.getElementById('themeToggle');
const protectionToggle = document.getElementById('protectionToggle');
const autoInboxScanToggle = document.getElementById('autoInboxScanToggle');
const emailConsentToggle = document.getElementById('emailConsentToggle');
const preOpenToggle = document.getElementById('preOpenToggle');
const emailWarningsToggle = document.getElementById('emailWarningsToggle');
const statEmailsScanned = document.getElementById('statEmailsScanned');
const statSuspiciousEmails = document.getElementById('statSuspiciousEmails');
const statMovedToSpam = document.getElementById('statMovedToSpam');
const statScanFailures = document.getElementById('statScanFailures');
const backendPill = document.getElementById('backendPill');
const strictModePill = document.getElementById('strictModePill');
const customBlocklistSummary = document.getElementById('customBlocklistSummary');
const currentUrlEl = document.getElementById('currentUrl');
const predictionEl = document.getElementById('predictionValue');
const riskEl = document.getElementById('riskValue');
const reasonsBox = document.getElementById('reasonsBox');
const rescanBtn = document.getElementById('rescanBtn');
const openDashboardBtn = document.getElementById('openDashboardBtn');
const markNotLegitBtn = document.getElementById('markNotLegitBtn');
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
  if (data.status === 'UNAVAILABLE') {
    predictionEl.textContent = 'PROTECTION UNAVAILABLE';
    predictionEl.style.color = 'var(--warn)';
    riskEl.textContent = '--';
    reasonsBox.textContent = (data.reasons || ['Backend unreachable; site not scanned.']).slice(0, 2).join(' · ');
    return;
  }
  const rawCls = data.classification || data.decision || data.prediction || 'NOT SCANNED';
  const cls = String(rawCls).toUpperCase();
  const numericRisk = data.risk_score !== null && data.risk_score !== undefined ? Number(data.risk_score) : null;
  const isHighRisk = numericRisk !== null && Number.isFinite(numericRisk) && numericRisk > 75 && !['SAFE', 'TRUSTED', 'BENIGN', 'LEGITIMATE'].includes(cls);
  const isUnder75Okay = (cls === 'UNVERIFIED' || cls === 'UNCERTAIN') && numericRisk !== null && Number.isFinite(numericRisk) && numericRisk < 75 && data.blocking_reason !== 'USER_CONFIGURED_BLOCKLIST';
  const userLabel = isHighRisk
    ? `NOT SAFE (${cls})`
    : isUnder75Okay ? 'OKAY'
    : (cls === 'SAFE' || cls === 'TRUSTED' || cls === 'BENIGN' || cls === 'LEGITIMATE') ? 'LEGITIMATE'
    : (cls === 'MALICIOUS' || cls === 'PHISHING') ? 'NOT LEGITIMATE'
    : (cls === 'GOVERNMENT_RESTRICTED') ? 'GOVERNMENT RESTRICTED'
    : (cls === 'SUSPICIOUS') ? 'SUSPICIOUS'
    : (cls === 'UNVERIFIED' || cls === 'UNCERTAIN') ? 'UNVERIFIED'
    : rawCls;
  predictionEl.textContent = userLabel;
  riskEl.textContent = numericRisk !== null ? `${numericRisk.toFixed(1)}/100` : '--';

  const isThreat = isHighRisk || cls === 'MALICIOUS' || cls === 'GOVERNMENT_RESTRICTED' || cls === 'PHISHING';
  const isSafe = !isHighRisk && (isUnder75Okay || cls === 'TRUSTED' || cls === 'SAFE' || cls === 'LEGITIMATE' || cls === 'BENIGN');
  predictionEl.style.color = isThreat ? 'var(--danger)' : isSafe ? 'var(--safe)' : 'var(--warn)';

  const reasons = Array.isArray(data.reasons) ? data.reasons : [];
  const reasonText = reasons.slice(0, 2).join(' | ');
  const ml = data.ml_risk?.prediction || data.ml_prediction || '';
  const mlNote = ml ? ` (ML: ${ml})` : '';
  if (isHighRisk) {
    reasonsBox.textContent = `NOT SAFE (Risk > 75% — page preview blocked). ${reasonText}${mlNote}`.trim();
  } else if (isUnder75Okay) {
    reasonsBox.textContent = `OKAY (Risk < 75% — no confirmed threat). ${reasonText}${mlNote}`.trim();
  } else if (cls === 'MALICIOUS' || cls === 'PHISHING') {
    reasonsBox.textContent = `NOT LEGITIMATE (confirmed malicious). ${reasonText}${mlNote}`.trim();
  } else if (cls === 'SUSPICIOUS') {
    reasonsBox.textContent = `SUSPICIOUS (caution). ${reasonText}${mlNote}`.trim();
  } else if (cls === 'UNVERIFIED' || cls === 'UNCERTAIN') {
    reasonsBox.textContent = `UNVERIFIED (insufficient evidence, not auto-blocked). ${reasonText}${mlNote}`.trim();
  } else if (cls === 'GOVERNMENT_RESTRICTED') {
    reasonsBox.textContent = `GOVERNMENT RESTRICTED. ${reasonText}`.trim();
  } else if (cls === 'TRUSTED' || cls === 'SAFE' || cls === 'LEGITIMATE' || cls === 'BENIGN') {
    reasonsBox.textContent = `LEGITIMATE. ${reasonText || 'No malicious indicators confirmed.'}${mlNote}`.trim();
  } else {
    reasonsBox.textContent = reasonText || 'No suspicious indicators detected.';
  }
}

function renderEmailStats(stats) {
  if (!stats) return;
  if (statEmailsScanned) statEmailsScanned.textContent = String(stats.emailsScanned || 0);
  if (statSuspiciousEmails) statSuspiciousEmails.textContent = String(stats.suspiciousEmailsDetected || 0);
  if (statMovedToSpam) statMovedToSpam.textContent = String(stats.emailsMovedToSpam || 0);
  if (statScanFailures) statScanFailures.textContent = String(stats.emailScanFailures || 0);
}

function applySettingsToControls(settings) {
  applyTheme(settings.theme);
  protectionToggle.checked = Boolean(settings.protectionEnabled);
  if (strictModePill) {
    strictModePill.textContent = settings.blockUnverifiedSites ? 'Strict: ON' : 'Strict: OFF';
  }
  if (customBlocklistSummary) {
    const domains = (settings.customBlockedDomains || [])
      .map((d) => (typeof d === 'string' ? d : d?.domain))
      .filter(Boolean);
    customBlocklistSummary.textContent = domains.length > 0 ? domains.join(', ') : 'None configured';
  }
  if (autoInboxScanToggle) autoInboxScanToggle.checked = Boolean(settings.autoInboxScanEnabled);
  if (emailConsentToggle) emailConsentToggle.checked = Boolean(settings.emailScanningConsent);
  if (preOpenToggle) preOpenToggle.checked = Boolean(settings.preOpenProtectionEnabled);
  if (emailWarningsToggle) emailWarningsToggle.checked = Boolean(settings.suspiciousEmailWarningsEnabled);
}

async function init() {
  const [settings, emailStats] = await Promise.all([getSettings(), getEmailStats()]);
  applySettingsToControls(settings);
  renderEmailStats(emailStats);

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
      if (chrome.runtime.lastError) return;
      if (resp?.ok) renderTabPrediction(resp.data);
    });
  }

  const blocked = await getBlockedEvents();
  if (blocked.length > 0) {
    recentAlertsList.replaceChildren();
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

autoInboxScanToggle?.addEventListener('change', async () => {
  await saveSettings({ autoInboxScanEnabled: autoInboxScanToggle.checked });
});

emailConsentToggle?.addEventListener('change', async () => {
  await saveSettings({ emailScanningConsent: emailConsentToggle.checked });
});

preOpenToggle?.addEventListener('change', async () => {
  await saveSettings({ preOpenProtectionEnabled: preOpenToggle.checked });
});

emailWarningsToggle?.addEventListener('change', async () => {
  await saveSettings({ suspiciousEmailWarningsEnabled: emailWarningsToggle.checked });
});

rescanBtn.addEventListener('click', () => {
  if (!activeTab?.url) return;
  rescanBtn.disabled = true;
  rescanBtn.textContent = 'Scanning Page...';

  const fallbackBackgroundScan = () => {
    chrome.runtime.sendMessage(
      {
        type: 'TF_SCAN_URL',
        url: activeTab.url,
        tabId: activeTab.id,
        includeExplanation: true,
        actionType: 'popup_rescan',
        forceRescan: true,
      },
      (resp) => {
        rescanBtn.disabled = false;
        rescanBtn.textContent = 'Rescan Current Site';
        if (!chrome.runtime.lastError && resp?.ok) {
          renderTabPrediction(resp.data);
        } else {
          const errMsg = chrome.runtime.lastError?.message || resp?.error || 'Backend unavailable';
          renderTabPrediction({ status: 'UNAVAILABLE', prediction: 'NOT_SCANNED', reasons: [errMsg] });
        }
      }
    );
  };

  if (typeof activeTab.id === 'number' && chrome.tabs?.sendMessage) {
    chrome.tabs.sendMessage(activeTab.id, { type: 'TF_RESCAN_PAGE' }, (pageResp) => {
      if (chrome.runtime.lastError || !pageResp) {
        fallbackBackgroundScan();
        return;
      }
      rescanBtn.disabled = false;
      rescanBtn.textContent = 'Rescan Current Site';
      if (pageResp.ok && pageResp.data) {
        renderTabPrediction(pageResp.data);
      } else {
        const errMsg = pageResp.error || 'Backend unavailable';
        renderTabPrediction({ status: 'UNAVAILABLE', prediction: 'NOT_SCANNED', reasons: [errMsg] });
      }
    });
  } else {
    fallbackBackgroundScan();
  }
});

chrome.storage?.onChanged?.addListener?.((changes, areaName) => {
  if (areaName !== 'local') return;
  if (changes.tf_settings?.newValue) {
    applySettingsToControls(changes.tf_settings.newValue);
  }
  if (changes.tf_email_stats?.newValue) {
    renderEmailStats(changes.tf_email_stats.newValue);
  }
});

openDashboardBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/dashboard.html') });
});

markNotLegitBtn?.addEventListener('click', () => {
  if (!activeTab?.url) return;
  markNotLegitBtn.disabled = true;
  markNotLegitBtn.textContent = 'Training & Blocking...';
  chrome.runtime.sendMessage(
    { type: 'TF_MARK_NOT_LEGIT', url: activeTab.url, tabId: activeTab.id },
    (resp) => {
      markNotLegitBtn.disabled = false;
      if (!chrome.runtime.lastError && resp?.ok) {
        markNotLegitBtn.textContent = 'Marked Not Legitimate & Blocked';
        if (resp.data) renderTabPrediction(resp.data);
      } else {
        markNotLegitBtn.textContent = 'Mark as Not Legitimate';
      }
    }
  );
});

init();
