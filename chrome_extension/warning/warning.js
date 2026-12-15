import { getSettings } from '../services/storage_service.js';

const params = new URLSearchParams(window.location.search);
const blockedUrl = params.get('url') || 'Unknown URL';
const prediction = params.get('prediction') || 'PHISHING';
const riskScore = params.get('risk_score') || '--';
const modelVersion = params.get('model_version') || 'url_v2_lr';
const timestamp = params.get('timestamp') || new Date().toISOString();
let reasons = [];
try {
  reasons = JSON.parse(params.get('reasons') || '[]');
} catch {
  reasons = [];
}

document.getElementById('blockedUrl').textContent = blockedUrl;
document.getElementById('prediction').textContent = prediction;
document.getElementById('riskScore').textContent = riskScore !== '--' ? `${Number(riskScore).toFixed(1)}/100` : '--';
document.getElementById('modelVersion').textContent = modelVersion;
document.getElementById('scanTimestamp').textContent = new Date(timestamp).toLocaleString();

const reasonsList = document.getElementById('reasonsList');
if (reasons.length === 0) {
  const li = document.createElement('li');
  li.textContent = 'Flagged by ThreatFusion AI URL lexical classifier.';
  reasonsList.appendChild(li);
} else {
  for (const r of reasons) {
    const li = document.createElement('li');
    li.textContent = String(r);
    reasonsList.appendChild(li);
  }
}

getSettings().then((s) => {
  document.documentElement.setAttribute('data-theme', s.theme === 'dark' ? 'dark' : 'light');
});

document.getElementById('returnBtn').addEventListener('click', () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.location.replace('about:blank');
  }
});

document.getElementById('detailsBtn').addEventListener('click', () => {
  document.getElementById('detailsPanel').classList.toggle('hidden');
});

const fpBtn = document.getElementById('fpBtn');
const fpStatus = document.getElementById('fpStatus');
fpBtn.addEventListener('click', () => {
  fpBtn.disabled = true;
  fpStatus.textContent = 'Submitting false-positive report to ThreatFusion backend...';
  chrome.runtime.sendMessage(
    { type: 'TF_REPORT_FP', url: blockedUrl, notes: 'User reported false positive from warning page.' },
    (resp) => {
      if (resp?.ok) {
        fpStatus.textContent = 'False-positive report saved. The block remains active until reviewed.';
      } else {
        fpStatus.textContent = `Could not submit report: ${resp?.error || 'Backend unavailable'}`;
        fpBtn.disabled = false;
      }
    }
  );
});
