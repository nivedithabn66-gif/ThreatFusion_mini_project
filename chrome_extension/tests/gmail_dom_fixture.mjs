/**
 * Controlled Gmail DOM fixture & automated test suite for:
 * - Automatic Inbox Scanning
 * - Pre-Open Email Interception (click + keyboard)
 * - Suspicious Email Warning Interface (View Spam, Move to Spam, Cancel)
 * - Deep Email Scanning & Link Guard
 * - Consent, Deduplication, SPA Navigation, Timeouts, and No Raw Body Persistence
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

class MockClassList {
  constructor(el) {
    this.el = el;
    this.set = new Set();
  }
  add(...names) { names.forEach((n) => this.set.add(n)); }
  remove(...names) { names.forEach((n) => this.set.delete(n)); }
  contains(n) { return this.set.has(n); }
  toggle(n) {
    if (this.set.has(n)) { this.set.delete(n); return false; }
    this.set.add(n); return true;
  }
}

class MockElement {
  constructor(tagName, ownerDocument) {
    this.tagName = tagName.toUpperCase();
    this.ownerDocument = ownerDocument;
    this.children = [];
    this.parentElement = null;
    this.attributes = new Map();
    this.dataset = {};
    this.style = {};
    this.listeners = new Map();
    this.classList = new MockClassList(this);
    this._textContent = '';
    this.checked = false;
    this.disabled = false;
    this.title = '';
    this.id = '';
    this.type = '';
  }

  set className(val) {
    this.attributes.set('class', String(val));
    this.classList = new MockClassList(this);
    String(val).split(/\s+/).filter(Boolean).forEach((c) => this.classList.add(c));
  }
  get className() { return this.attributes.get('class') || ''; }

  set id(val) {
    this._id = String(val);
    if (val) this.attributes.set('id', String(val));
    else this.attributes.delete('id');
  }
  get id() { return this._id || ''; }

  set textContent(val) { this._textContent = String(val ?? ''); }
  get textContent() {
    if (this.children.length === 0) return this._textContent;
    return this._textContent + this.children.map((c) => c.textContent).join('');
  }
  get innerText() { return this.textContent; }

  setAttribute(k, v) {
    const val = String(v);
    this.attributes.set(k, val);
    if (k === 'id') this._id = val;
    if (k === 'class') this.className = val;
  }
  getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
  hasAttribute(k) { return this.attributes.has(k); }

  appendChild(child) {
    if (child.parentElement) child.parentElement.removeChild(child);
    child.parentElement = this;
    this.children.push(child);
    this.ownerDocument._notifyMutation();
    return child;
  }
  prepend(child) {
    if (child.parentElement) child.parentElement.removeChild(child);
    child.parentElement = this;
    this.children.unshift(child);
    this.ownerDocument._notifyMutation();
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
      child.parentElement = null;
      this.ownerDocument._notifyMutation();
    }
    return child;
  }
  remove() {
    if (this.parentElement) this.parentElement.removeChild(this);
  }
  replaceChildren(...nodes) {
    this.children.forEach((c) => { c.parentElement = null; });
    this.children = [];
    nodes.forEach((n) => this.appendChild(n));
  }

  addEventListener(type, fn, capture = false) {
    const key = `${type}:${Boolean(capture)}`;
    if (!this.listeners.has(key)) this.listeners.set(key, []);
    this.listeners.get(key).push(fn);
  }

  dispatchEvent(event) {
    event.target = event.target || this;
    const path = [];
    let cur = this;
    while (cur) {
      path.unshift(cur);
      cur = cur.parentElement;
    }
    if (!path.includes(this.ownerDocument)) path.unshift(this.ownerDocument);

    // Capture phase
    for (const node of path) {
      if (event._stopped) break;
      const fns = node.listeners.get(`${event.type}:true`) || [];
      for (const fn of fns) {
        fn.call(node, event);
        if (event._stopped) break;
      }
    }
    // Bubble phase
    if (!event._stopped && event.bubbles !== false) {
      for (let i = path.length - 1; i >= 0; i--) {
        if (event._stopped) break;
        const node = path[i];
        const fns = node.listeners.get(`${event.type}:false`) || [];
        for (const fn of fns) {
          fn.call(node, event);
          if (event._stopped) break;
        }
      }
    }
    return !event.defaultPrevented;
  }

  click() {
    if (this.tagName === 'INPUT' && this.type === 'checkbox') {
      this.checked = !this.checked;
    }
    if (this.getAttribute('role') === 'checkbox') {
      const next = this.getAttribute('aria-checked') === 'true' ? 'false' : 'true';
      this.setAttribute('aria-checked', next);
    }
    return this.dispatchEvent(new MockEvent('click', { bubbles: true, cancelable: true }));
  }

  matches(selector) {
    return selector.split(',').some((part) => matchSingleSelector(this, part.trim()));
  }
  closest(selector) {
    let cur = this;
    while (cur && cur !== this.ownerDocument) {
      if (cur.matches(selector)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const ch of node.children || []) {
        if (ch.matches(selector)) out.push(ch);
        walk(ch);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function splitSelectorParts(sel) {
  const parts = [];
  let current = '';
  let bracketDepth = 0;
  let inQuotes = false;
  for (let i = 0; i < sel.length; i++) {
    const ch = sel[i];
    if (ch === '"' && sel[i - 1] !== '\\') inQuotes = !inQuotes;
    if (!inQuotes) {
      if (ch === '[') bracketDepth++;
      else if (ch === ']' && bracketDepth > 0) bracketDepth--;
    }
    if (!inQuotes && bracketDepth === 0 && /\s/.test(ch)) {
      if (current) {
        parts.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current) parts.push(current);
  return parts;
}

function matchSingleSelector(el, sel) {
  if (!sel) return false;
  const parts = splitSelectorParts(sel);
  if (parts.length > 1) {
    const last = parts.pop();
    if (!matchCompound(el, last)) return false;
    let cur = el.parentElement;
    while (parts.length > 0 && cur) {
      if (matchCompound(cur, parts[parts.length - 1])) parts.pop();
      cur = cur.parentElement;
    }
    return parts.length === 0;
  }
  return matchCompound(el, parts[0] || sel);
}

function matchCompound(el, sel) {
  let rem = sel;
  const tagMatch = rem.match(/^([a-zA-Z0-9_-]+)/);
  if (tagMatch) {
    if (el.tagName !== tagMatch[1].toUpperCase()) return false;
    rem = rem.slice(tagMatch[1].length);
  }
  const idMatches = [...rem.matchAll(/#([a-zA-Z0-9_-]+)/g)];
  for (const m of idMatches) {
    if (el.id !== m[1]) return false;
    rem = rem.replace(m[0], '');
  }
  const clsMatches = [...rem.matchAll(/\.([a-zA-Z0-9_-]+)/g)];
  for (const m of clsMatches) {
    if (!el.classList.contains(m[1])) return false;
    rem = rem.replace(m[0], '');
  }
  const attrMatches = [...rem.matchAll(/\[([^\]=*~^$]+)(?:([*^$]?=)"([^"]*)"(?:\s+i)?)?\]/g)];
  for (const m of attrMatches) {
    const [, attr, op, val] = m;
    const actual = el.getAttribute(attr);
    if (actual === null) return false;
    if (op === '=' && actual !== val) return false;
    if (op === '*=' && !actual.toLowerCase().includes(val.toLowerCase())) return false;
  }
  return true;
}

class MockEvent {
  constructor(type, opts = {}) {
    this.type = type;
    this.bubbles = opts.bubbles ?? true;
    this.cancelable = opts.cancelable ?? true;
    this.button = opts.button ?? 0;
    this.key = opts.key || '';
    this.metaKey = Boolean(opts.metaKey);
    this.ctrlKey = Boolean(opts.ctrlKey);
    this.shiftKey = Boolean(opts.shiftKey);
    this.altKey = Boolean(opts.altKey);
    this.defaultPrevented = false;
    this._stopped = false;
    this.target = null;
  }
  preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
  stopPropagation() { this._stopped = true; }
}

class MockDocument {
  constructor() {
    this.listeners = new Map();
    this.body = new MockElement('body', this);
    this.activeElement = this.body;
    this._observers = [];
  }
  createElement(tag) { return new MockElement(tag, this); }
  getElementById(id) { return this.body.querySelector(`#${id}`); }
  querySelector(sel) { return this.body.querySelector(sel); }
  querySelectorAll(sel) { return this.body.querySelectorAll(sel); }
  contains(el) {
    let cur = el;
    while (cur) {
      if (cur === this.body) return true;
      cur = cur.parentElement;
    }
    return false;
  }
  addEventListener(type, fn, capture = false) {
    const key = `${type}:${Boolean(capture)}`;
    if (!this.listeners.has(key)) this.listeners.set(key, []);
    this.listeners.get(key).push(fn);
  }
  _notifyMutation() {
    for (const obs of this._observers) {
      obs._trigger();
    }
  }
}

class MockMutationObserver {
  constructor(cb) {
    this.cb = cb;
    this.doc = null;
  }
  observe(target) {
    this.doc = target.ownerDocument || globalThis.document;
    this.doc._observers.push(this);
  }
  _trigger() {
    this.cb([], this);
  }
}

function buildInboxRow(doc, { threadId, senderName, senderEmail, subject, snippet, links = [] }) {
  const tr = doc.createElement('tr');
  tr.className = 'zA';
  tr.setAttribute('data-legacy-thread-id', threadId);

  const tdChk = doc.createElement('td');
  tdChk.className = 'oZ-x3';
  const chk = doc.createElement('div');
  chk.setAttribute('role', 'checkbox');
  chk.setAttribute('aria-checked', 'false');
  tdChk.appendChild(chk);

  const tdSender = doc.createElement('td');
  tdSender.className = 'yW';
  const spanSender = doc.createElement('span');
  spanSender.setAttribute('email', senderEmail);
  spanSender.setAttribute('name', senderName);
  spanSender.textContent = senderName;
  tdSender.appendChild(spanSender);

  const tdSubj = doc.createElement('td');
  tdSubj.className = 'y6';
  const spanSubj = doc.createElement('span');
  spanSubj.className = 'bog';
  spanSubj.textContent = subject;
  const spanSnippet = doc.createElement('span');
  spanSnippet.className = 'y2';
  spanSnippet.textContent = ` - ${snippet}`;
  tdSubj.appendChild(spanSubj);
  tdSubj.appendChild(spanSnippet);

  for (const href of links) {
    const a = doc.createElement('a');
    a.setAttribute('href', href);
    a.textContent = href;
    tdSubj.appendChild(a);
  }

  tr.appendChild(tdChk);
  tr.appendChild(tdSender);
  tr.appendChild(tdSubj);
  return tr;
}

export async function runGmailPreOpenSuite() {
  const extRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const memStore = {};
  const windowListeners = new Map();
  let fetchLog = [];
  let fetchMode = 'normal';

  const doc = new MockDocument();
  const mainEl = doc.createElement('div');
  mainEl.setAttribute('role', 'main');
  const toolbar = doc.createElement('div');
  const spamBtn = doc.createElement('div');
  spamBtn.setAttribute('role', 'button');
  spamBtn.setAttribute('aria-label', 'Report spam');
  toolbar.appendChild(spamBtn);
  const tableEl = doc.createElement('table');
  mainEl.appendChild(toolbar);
  mainEl.appendChild(tableEl);
  doc.body.appendChild(mainEl);

  globalThis.window = {
    location: { hostname: 'mail.google.com', href: 'https://mail.google.com/mail/u/0/#inbox' },
    __tfAllowNonGmailHost: true,
    openedUrls: [],
    open: (url) => { globalThis.window.openedUrls.push(url); },
    addEventListener: (t, fn) => {
      if (!windowListeners.has(t)) windowListeners.set(t, []);
      windowListeners.get(t).push(fn);
    },
    dispatchEvent: (ev) => {
      for (const fn of windowListeners.get(ev.type) || []) fn(ev);
    },
  };
  globalThis.document = doc;
  globalThis.MouseEvent = MockEvent;
  globalThis.KeyboardEvent = MockEvent;
  globalThis.MutationObserver = MockMutationObserver;

  globalThis.fetch = async (url, opts) => {
    fetchLog.push({ url, body: opts?.body ? JSON.parse(opts.body) : null });
    if (fetchMode === 'timeout') {
      const err = new Error('Aborted');
      err.name = 'AbortError';
      throw err;
    }
    if (fetchMode === 'unavailable') {
      throw new Error('ECONNREFUSED');
    }
    if (url.endsWith('/api/url/verify')) {
      const body = JSON.parse(opts.body);
      let cls = 'SAFE';
      let risk = 5.0;
      if (body.url.includes('phishing-fixture.example')) {
        cls = 'MALICIOUS';
        risk = 97.5;
      } else if (body.url.includes('unverified-auth.example')) {
        cls = 'UNVERIFIED';
        risk = 82.0;
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            url: body.url,
            classification: cls,
            reason: `URL=${cls}`,
            evidence_sources: ['url_v3_lr'],
            applicable_jurisdiction: { country_code: 'IN' },
            model_version: 'url_v3_lr',
            ml_risk: { prediction: cls === 'MALICIOUS' ? 'PHISHING' : 'BENIGN', risk_score: risk, confidence: 0.9, reasons: [] },
          };
        },
      };
    }
    if (url.endsWith('/api/email/scan')) {
      const body = JSON.parse(opts.body);
      const txt = `${body.subject || ''} ${body.body || ''}`.toLowerCase();
      const isPhish = txt.includes('urgent') || txt.includes('verify') || txt.includes('suspended');
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            module: 'email',
            prediction: isPhish ? 'PHISHING' : 'LEGITIMATE',
            risk_score: isPhish ? 92.0 : 4.0,
            confidence: 0.92,
            reasons: isPhish ? ['Urgent credential language detected'] : ['Normal correspondence'],
            model_version: 'email_tfidf_lr_v1',
          };
        },
      };
    }
    if (url.endsWith('/api/explain/email')) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            module: 'email',
            top_features: [{ feature: 'urgent', contribution: 1.42 }],
          };
        },
      };
    }
    return { ok: false, status: 500, async json() { return { error: 'Mock 500' }; } };
  };

  // Wire chrome.* to real background modules
  const storageMod = await import('../services/storage_service.js');
  const protMod = await import('../background/protection_manager.js');

  globalThis.chrome = {
    runtime: {
      id: 'test-ext-id',
      lastError: null,
      getURL: (p) => `chrome-extension://test-ext-id/${p}`,
      sendMessage: (msg, cb) => {
        (async () => {
          try {
            if (msg.type === 'TF_GET_EMAIL_SETTINGS') {
              const s = await storageMod.getSettings();
              cb({ ok: true, data: s });
            } else if (msg.type === 'TF_SCAN_EMAIL') {
              const data = await protMod.evaluateEmailPayload(msg);
              cb({ ok: true, data });
            } else if (msg.type === 'TF_EMAIL_MOVED_TO_SPAM') {
              const data = await protMod.recordEmailMovedToSpam();
              cb({ ok: true, data });
            } else {
              cb({ ok: false, error: 'Unknown type' });
            }
          } catch (err) {
            cb({ ok: false, error: err.message });
          }
        })();
      },
    },
    storage: {
      local: {
        async get(key) { return { [key]: memStore[key] }; },
        async set(obj) { Object.assign(memStore, obj); },
      },
      onChanged: {
        _listeners: [],
        addListener(fn) { this._listeners.push(fn); },
        emit(changes) { this._listeners.forEach((fn) => fn(changes, 'local')); },
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() { return []; },
      async updateDynamicRules() {},
    },
    action: { async setBadgeText() {}, async setBadgeBackgroundColor() {} },
  };

  await storageMod.clearAllExtensionData();
  await storageMod.saveSettings({
    protectionEnabled: true,
    urlScanningEnabled: true,
    emailScanningConsent: true,
    autoInboxScanEnabled: true,
    preOpenProtectionEnabled: true,
    suspiciousEmailWarningsEnabled: true,
    countryCode: 'IN',
  });

  // Load adapter + scanner scripts into global context
  const adapterCode = fs.readFileSync(path.join(extRoot, 'content/gmail_adapter.js'), 'utf8');
  const scannerCode = fs.readFileSync(path.join(extRoot, 'content/email_scanner.js'), 'utf8');
  new Function(adapterCode)();
  new Function(scannerCode)();
  await window.__tfEmailScannerTestApi.refreshSettings();

  // Build rows:
  // 1. Legitimate
  const legitRow = buildInboxRow(doc, {
    threadId: 'thread-legit-1',
    senderName: 'Team Updates',
    senderEmail: 'updates@company.example',
    subject: 'Weekly Sprint Notes',
    snippet: 'Here are the notes from our Tuesday sync.',
  });
  // 2. Confirmed Phishing (has verified MALICIOUS URL)
  const phishRow = buildInboxRow(doc, {
    threadId: 'thread-phish-2',
    senderName: 'Security Desk',
    senderEmail: 'alert@phishing-fixture.example',
    subject: 'Urgent: Account Suspended',
    snippet: 'Verify your login immediately at https://phishing-fixture.example/login',
    links: ['https://phishing-fixture.example/login'],
  });
  // 3. Unverified (ML-only suspicion, no malicious URL)
  const unverifiedRow = buildInboxRow(doc, {
    threadId: 'thread-unv-3',
    senderName: 'Auth Notice',
    senderEmail: 'notice@unverified-auth.example',
    subject: 'Urgent password check',
    snippet: 'Please review your recent login activity.',
    links: ['https://unverified-auth.example/check'],
  });

  let openedThread = null;
  const openRowHandler = (row, id) => {
    row.querySelector('.y6').addEventListener('click', () => { openedThread = id; });
  };
  openRowHandler(legitRow, 'thread-legit-1');
  openRowHandler(phishRow, 'thread-phish-2');
  openRowHandler(unverifiedRow, 'thread-unv-3');

  tableEl.appendChild(legitRow);
  tableEl.appendChild(phishRow);
  tableEl.appendChild(unverifiedRow);

  // Wait for automatic inbox scan queue to complete
  window.__tfEmailScannerTestApi.scanVisibleInboxRows();
  await new Promise((r) => setTimeout(r, 400));

  // Test 1: Legitimate inbox email -> SAFE badge, click opens normally
  assert.equal(legitRow.querySelector('.tf-inbox-badge')?.getAttribute('data-tf-classification'), 'SAFE');
  openedThread = null;
  legitRow.querySelector('.bog').click();
  assert.equal(openedThread, 'thread-legit-1');
  assert.equal(doc.getElementById('tf-preopen-warning-modal'), null);

  // Test 2: Confirmed phishing email -> MALICIOUS badge, pre-open intercepted, modal displayed
  assert.equal(phishRow.querySelector('.tf-inbox-badge')?.getAttribute('data-tf-classification'), 'MALICIOUS');
  openedThread = null;
  phishRow.querySelector('.bog').click();
  assert.equal(openedThread, null);
  const phishModal = doc.getElementById('tf-preopen-warning-modal');
  assert.ok(phishModal, 'Expected pre-open warning modal for confirmed phishing');
  assert.ok(phishModal.textContent.includes('THREATFUSION AI WARNING'));
  assert.ok(phishModal.textContent.includes('phishing-fixture.example'));
  assert.ok(phishModal.textContent.includes('full email body has not been loaded'));

  // Test 12: User cancels warning -> closes modal, stays in inbox
  doc.getElementById('tf-btn-cancel').click();
  assert.equal(doc.getElementById('tf-preopen-warning-modal'), null);
  assert.equal(openedThread, null);

  // Test 3: Unverified email -> UNVERIFIED badge, caution modal shown without auto-blocking as MALICIOUS
  assert.equal(unverifiedRow.querySelector('.tf-inbox-badge')?.getAttribute('data-tf-classification'), 'UNVERIFIED');
  unverifiedRow.querySelector('.bog').click();
  const unvModal = doc.getElementById('tf-preopen-warning-modal');
  assert.ok(unvModal);
  assert.ok(unvModal.textContent.includes('UNVERIFIED'));
  doc.getElementById('tf-btn-cancel').click();

  // Test 9: Keyboard-based email opening (Enter on focused phishing row)
  doc.activeElement = phishRow;
  const enterEv = new MockEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
  phishRow.dispatchEvent(enterEv);
  assert.equal(enterEv.defaultPrevented, true);
  assert.ok(doc.getElementById('tf-preopen-warning-modal'));

  // Test 10: User selects VIEW SPAM -> opens email, triggers deep_body scan + link guard
  // Simulate Gmail rendering the opened email when VIEW SPAM opens it
  phishRow.querySelector('.y6').addEventListener('click', () => {
    const openWrap = doc.createElement('div');
    openWrap.setAttribute('data-legacy-thread-id', 'thread-phish-2');
    const h2 = doc.createElement('h2');
    h2.className = 'hP';
    h2.textContent = 'Urgent: Account Suspended';
    const bodyDiv = doc.createElement('div');
    bodyDiv.className = 'a3s aiL';
    bodyDiv.textContent = 'RAW_SECRET_BODY_DO_NOT_PERSIST Click link: ';
    const badLink = doc.createElement('a');
    badLink.setAttribute('href', 'https://phishing-fixture.example/login');
    badLink.textContent = 'Verify Now';
    bodyDiv.appendChild(badLink);
    openWrap.appendChild(h2);
    openWrap.appendChild(bodyDiv);
    mainEl.appendChild(openWrap);
  });
  doc.getElementById('tf-btn-view-spam').click();
  await window.__tfEmailScannerTestApi.scanVisibleOpenEmail();
  const banner = doc.getElementById('tf-email-protection-banner');
  assert.ok(banner, 'Expected Warning View banner inside opened email');
  assert.ok(banner.textContent.includes('[WARNING VIEW]'));
  // Clicking guarded link inside opened warning view shows link warning modal and does not navigate
  const badLinkEl = doc.querySelector('div.a3s.aiL a');
  badLinkEl.click();
  assert.ok(doc.getElementById('tf-link-warning-modal'), 'Expected external link warning modal');
  doc.getElementById('tf-link-warning-modal').remove();

  // Test 11: User selects MOVE TO SPAM -> requires confirmation, verifies row removal, updates stats
  spamBtn.addEventListener('click', () => {
    phishRow.remove();
  });
  // Re-trigger modal on unverifiedRow (or phishRow before removal) -> let's test Move to Spam on unverifiedRow
  unverifiedRow.querySelector('.bog').click();
  const moveBtn = doc.getElementById('tf-btn-move-spam');
  moveBtn.click(); // 1st click: confirmation prompt
  assert.equal(moveBtn.textContent, 'CONFIRM MOVE TO SPAM');
  spamBtn.addEventListener('click', () => { unverifiedRow.remove(); });
  moveBtn.click(); // 2nd click: confirmed
  await new Promise((r) => setTimeout(r, 350));
  assert.equal(doc.contains(unverifiedRow), false);
  const statsAfterSpam = await storageMod.getEmailStats();
  assert.equal(statsAfterSpam.emailsMovedToSpam, 1);

  // Test 7: Duplicate inbox message -> scanning legitRow again does not call /api/email/scan
  fetchLog = [];
  window.__tfEmailScannerTestApi.scanVisibleInboxRows();
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(fetchLog.filter((f) => f.url.endsWith('/api/email/scan')).length, 0);

  // Test 8: Newly arriving message (MutationObserver)
  const newRow = buildInboxRow(doc, {
    threadId: 'thread-new-4',
    senderName: 'New Sender',
    senderEmail: 'new@company.example',
    subject: 'Project Schedule',
    snippet: 'Updated timeline attached.',
  });
  tableEl.appendChild(newRow);
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(newRow.querySelector('.tf-inbox-badge')?.getAttribute('data-tf-classification'), 'SAFE');

  // Test 5 & 6: Consent disabled vs enabled
  await storageMod.saveSettings({ emailScanningConsent: false });
  chrome.storage.onChanged.emit({ tf_settings: { newValue: await storageMod.getSettings() } });
  fetchLog = [];
  const noConsentRow = buildInboxRow(doc, {
    threadId: 'thread-noconsent-5',
    senderName: 'Private',
    senderEmail: 'private@company.example',
    subject: 'Urgent private matter',
    snippet: 'Confidential text',
  });
  tableEl.appendChild(noConsentRow);
  await new Promise((r) => setTimeout(r, 1000));
  assert.equal(fetchLog.filter((f) => f.url.endsWith('/api/email/scan')).length, 0);
  assert.equal(noConsentRow.querySelector('.tf-inbox-badge')?.getAttribute('data-tf-classification'), 'CONSENT_DISABLED');

  // Re-enable consent
  await storageMod.saveSettings({ emailScanningConsent: true });
  chrome.storage.onChanged.emit({ tf_settings: { newValue: await storageMod.getSettings() } });
  await new Promise((r) => setTimeout(r, 1000));
  assert.ok(fetchLog.some((f) => f.url.endsWith('/api/email/scan')));

  // Test 4 & 14: Scan unavailable & Backend timeout
  fetchMode = 'timeout';
  const timeoutRow = buildInboxRow(doc, {
    threadId: 'thread-timeout-6',
    senderName: 'Timeout Sender',
    senderEmail: 't@company.example',
    subject: 'Timeout Check',
    snippet: 'Testing timeout handling',
  });
  tableEl.appendChild(timeoutRow);
  await new Promise((r) => setTimeout(r, 1200));
  assert.equal(timeoutRow.querySelector('.tf-inbox-badge')?.getAttribute('data-tf-classification'), 'SCAN_UNAVAILABLE');
  timeoutRow.querySelector('.bog').click();
  const timeoutModal = doc.getElementById('tf-preopen-warning-modal');
  assert.ok(timeoutModal, 'Scan unavailable must warn instead of treating as safe');
  assert.ok(timeoutModal.textContent.includes('SCAN UNAVAILABLE'));
  doc.getElementById('tf-btn-cancel').click();
  fetchMode = 'normal';

  // Test 13: Gmail SPA navigation (hashchange)
  window.location.href = 'https://mail.google.com/mail/u/0/#sent';
  window.dispatchEvent(new MockEvent('hashchange'));
  await new Promise((r) => setTimeout(r, 450));

  // Test 15: No raw email body stored anywhere in chrome.storage.local
  const serializedStorage = JSON.stringify(memStore);
  assert.equal(serializedStorage.includes('RAW_SECRET_BODY_DO_NOT_PERSIST'), false);
  assert.equal(serializedStorage.includes('Confidential text'), false);

  console.log('ALL_GMAIL_PREOPEN_FIXTURE_TESTS_PASSED');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  runGmailPreOpenSuite();
}
