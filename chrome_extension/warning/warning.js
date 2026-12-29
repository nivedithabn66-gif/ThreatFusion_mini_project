import { getSettings } from '../services/storage_service.js';

const params = new URLSearchParams(window.location.search);
const blockedUrl = params.get('url') || 'Unknown URL';
const classification = params.get('classification') || params.get('prediction') || 'MALICIOUS';
const userLabel = params.get('user_label') || (classification === 'MALICIOUS' ? 'NOT LEGITIMATE' : (classification === 'SAFE' || classification === 'TRUSTED') ? 'LEGITIMATE' : classification);
const blockingReason = params.get('blocking_reason') || '';
const customDomain = params.get('custom_domain') || '';
const riskScore = params.get('risk_score') || '--';
const modelVersion = params.get('model_version') || 'url_v3_lr';
const countryCode = params.get('country_code') || 'UNKNOWN';
const authority = params.get('authority') || '';
const orderRef = params.get('order_reference') || '';
const scope = params.get('scope') || '';
const timestamp = params.get('timestamp') || new Date().toISOString();
let reasons = [];
try {
  reasons = JSON.parse(params.get('reasons') || '[]');
} catch {
  reasons = [];
}

if (classification === 'GOVERNMENT_RESTRICTED' || userLabel === 'GOVERNMENT RESTRICTED') {
  const headline = document.querySelector('.headline');
  const lead = document.querySelector('.lead');
  if (headline) headline.textContent = 'Website Restricted by Official Authority';
  if (lead) {
    lead.textContent =
      `Access to this destination is restricted in jurisdiction ${countryCode}` +
      (authority ? ` by ${authority}` : '') +
      (orderRef ? ` (Order/Ref: ${orderRef})` : '') +
      (scope ? ` [Scope: ${scope}]` : '') +
      '. This is a legal/official restriction, not a malware classification.';
  }
} else if (blockingReason === 'HIGH_RISK_THRESHOLD_EXCEEDED') {
  const headline = document.querySelector('.headline');
  const lead = document.querySelector('.lead');
  if (headline) headline.textContent = 'THREATFUSION AI – THIS WEBSITE IS NOT SAFE';
  if (lead) {
    lead.textContent =
      `This page was not previewed because its risk score (${riskScore}%) exceeds the 75% safety threshold.`;
  }
}

let parsedDomain = customDomain || 'Unknown Domain';
try {
  if (blockedUrl && blockedUrl !== 'Unknown URL') {
    parsedDomain = new URL(blockedUrl).hostname || parsedDomain;
  }
} catch {
  // keep fallback
}

document.getElementById('blockedDomain').textContent = parsedDomain;
document.getElementById('blockedUrl').textContent = blockedUrl;
document.getElementById('prediction').textContent = userLabel;
document.getElementById('blockingReason').textContent = blockingReason || classification;
document.getElementById('riskScore').textContent = riskScore !== '--' ? `${Number(riskScore).toFixed(1)}/100` : '--';
document.getElementById('modelVersion').textContent = modelVersion;

const continueBtn = document.getElementById('continueBtn');
const allowContinue =
  blockingReason === 'USER_CONFIGURED_BLOCKLIST' ||
  blockingReason === 'HIGH_RISK_THRESHOLD_EXCEEDED' ||
  blockingReason === 'UNVERIFIED_POLICY' ||
  blockingReason === 'SUSPICIOUS_POLICY' ||
  classification === 'UNVERIFIED' ||
  classification === 'SUSPICIOUS';
if (continueBtn && allowContinue && blockedUrl.startsWith('http')) {
  continueBtn.classList.remove('hidden');
  continueBtn.addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'TF_ALLOW_ONCE', url: blockedUrl }, () => {
      window.location.replace(blockedUrl);
    });
  });
}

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
        fpStatus.textContent = 'False-positive saved & trained! Opening website...';
        setTimeout(() => {
          window.location.replace(blockedUrl);
        }, 700);
      } else {
        fpStatus.textContent = `Could not submit report: ${resp?.error || 'Backend unavailable'}`;
        fpBtn.disabled = false;
      }
    }
  );
});
