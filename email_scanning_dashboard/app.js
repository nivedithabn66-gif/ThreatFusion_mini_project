import {
  checkBackendHealth,
  explainEmail,
  fetchEmailSummary,
  recordEmailTelemetry,
  scanEmail,
} from './services/api_client.js';
import {
  classifyEmailVerdict,
  extractEmailIndicators,
  sanitizeHistoryRecord,
} from './services/email_policy.js';

const STORAGE_KEY = 'tf_email_dashboard_history';
const THEME_KEY = 'tf_email_dashboard_theme';

const $ = (id) => document.getElementById(id);

function loadLocalHistory() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
  } catch {
    return [];
  }
}

function saveLocalHistory(entry) {
  const list = [sanitizeHistoryRecord(entry), ...loadLocalHistory()].slice(0, 40);
  localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
  renderHistory(list);
}

function renderHistory(list) {
  const tbody = $('historyTable');
  tbody.replaceChildren();
  if (!list.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'muted';
    td.textContent = 'No email scans recorded yet.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const item of list) {
    const tr = document.createElement('tr');
    for (const val of [
      item.sender,
      item.subject,
      item.category,
      item.risk_score != null ? `${Number(item.risk_score).toFixed(1)}/100` : '--',
      new Date(item.timestamp).toLocaleTimeString(),
    ]) {
      const td = document.createElement('td');
      td.textContent = val;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

async function refreshTelemetry() {
  const baseUrl = $('backendUrl').value;
  const badge = $('healthBadge');
  try {
    const health = await checkBackendHealth(baseUrl);
    const emailUp = health?.modules?.email?.available;
    badge.textContent = emailUp ? 'Backend Online (email_tfidf_lr_v1)' : 'Email Model Unavailable';
    badge.className = `pill ${emailUp ? 'pill-safe' : 'pill-warn'}`;
  } catch {
    badge.textContent = 'Backend Offline';
    badge.className = 'pill pill-danger';
  }

  try {
    const data = await fetchEmailSummary(baseUrl);
    const s = data?.summary || {};
    $('kpiTotal').textContent = String(s.total_emails_scanned ?? 0);
    $('kpiGenuine').textContent = String(s.genuine_emails ?? 0);
    $('kpiPhishing').textContent = String((s.phishing_emails ?? 0) + (s.fraud_indicators ?? 0));
    $('kpiSuspicious').textContent = String((s.suspicious_emails ?? 0) + (s.spam_emails ?? 0));
    $('kpiSpam').textContent = String(s.moved_to_spam ?? 0);
    $('kpiTrash').textContent = String(s.moved_to_trash ?? 0);
  } catch {
    // Keep existing KPI values when offline
  }
}

function renderVerdict(verdict, mlResult, xaiResult) {
  const pill = $('verdictPill');
  pill.textContent = verdict.category;
  pill.className = `pill pill-${verdict.severity}`;
  $('verdictHeadline').textContent = verdict.headline;
  $('verdictCategory').textContent = verdict.category;
  $('verdictRisk').textContent = mlResult?.risk_score != null ? `${Number(mlResult.risk_score).toFixed(1)}/100` : '--';
  $('verdictConf').textContent = mlResult?.confidence != null ? `${(Number(mlResult.confidence) * 100).toFixed(1)}%` : '--';
  $('verdictModel').textContent = mlResult?.model_version || 'email_tfidf_lr_v1';

  const reasonsList = $('reasonsList');
  reasonsList.replaceChildren();
  for (const r of verdict.reasons || []) {
    const li = document.createElement('li');
    li.textContent = r;
    reasonsList.appendChild(li);
  }

  const xaiList = $('xaiList');
  xaiList.replaceChildren();
  const feats = xaiResult?.top_features || [];
  if (!feats.length) {
    const li = document.createElement('li');
    li.className = 'muted';
    li.textContent = 'No token attribution returned.';
    xaiList.appendChild(li);
  } else {
    for (const f of feats.slice(0, 6)) {
      const li = document.createElement('li');
      li.textContent = `${f.feature}: ${Number(f.contribution).toFixed(3)}`;
      xaiList.appendChild(li);
    }
  }
}

async function handleScan() {
  const baseUrl = $('backendUrl').value;
  const sender = $('senderInput').value.trim();
  const subject = $('subjectInput').value.trim();
  const body = $('bodyInput').value.trim();
  const consent = $('consentToggle').checked;

  const indicators = extractEmailIndicators({ sender, subject, body });
  if (!consent) {
    const verdict = classifyEmailVerdict({ consentEnabled: false, indicators });
    renderVerdict(verdict, null, null);
    return;
  }

  if (!subject && !body) {
    $('verdictHeadline').textContent = 'Please enter a subject or email body before scanning.';
    return;
  }

  const scanBtn = $('scanBtn');
  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning...';
  try {
    const mlResult = await scanEmail(baseUrl, { subject, body });
    const xaiResult = await explainEmail(baseUrl, { subject, body }).catch(() => null);
    const verdict = classifyEmailVerdict({ mlResult, indicators, consentEnabled: true });
    renderVerdict(verdict, mlResult, xaiResult);

    saveLocalHistory({
      sender: sender || 'unknown',
      subject: subject || '(No Subject)',
      category: verdict.category,
      risk_score: mlResult.risk_score,
      confidence: mlResult.confidence,
      reasons: verdict.reasons,
    });

    await recordEmailTelemetry(baseUrl, {
      sender: sender || 'unknown',
      subject: subject || '(No Subject)',
      classification: verdict.category,
      risk_score: mlResult.risk_score ?? 0,
      confidence: mlResult.confidence ?? null,
      indicators: verdict.reasons,
      action: 'scanned',
      action_status: 'dashboard_manual',
    }).catch(() => {});

    await refreshTelemetry();
  } catch {
    const verdict = classifyEmailVerdict({ mlResult: null, indicators, consentEnabled: true });
    renderVerdict(verdict, null, null);
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Scan Email';
  }
}

$('themeBtn').addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  $('themeBtn').textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
  localStorage.setItem(THEME_KEY, next);
});

$('refreshBtn').addEventListener('click', refreshTelemetry);
$('scanBtn').addEventListener('click', handleScan);
$('sampleLegitBtn').addEventListener('click', () => {
  $('senderInput').value = 'Faculty Coordinator <updates@college.edu>';
  $('subjectInput').value = 'CS301 Weekly Project Sync';
  $('bodyInput').value = 'Hi team, please find the updated schedule for Thursday 3 PM lab review.';
});
$('samplePhishBtn').addEventListener('click', () => {
  $('senderInput').value = 'PayPal Security <alert@random-verify.example>';
  $('subjectInput').value = 'URGENT: Account Suspended Verify Immediately';
  $('bodyInput').value = 'Your account is locked. Click http://192.168.1.50/verify-password to confirm your PIN and wire transfer.';
});
$('clearBtn').addEventListener('click', () => {
  $('senderInput').value = '';
  $('subjectInput').value = '';
  $('bodyInput').value = '';
});
$('clearHistoryBtn').addEventListener('click', () => {
  localStorage.removeItem(STORAGE_KEY);
  renderHistory([]);
});

const savedTheme = localStorage.getItem(THEME_KEY) || 'light';
document.documentElement.setAttribute('data-theme', savedTheme);
$('themeBtn').textContent = savedTheme === 'dark' ? 'Light Mode' : 'Dark Mode';
renderHistory(loadLocalHistory());
refreshTelemetry();
