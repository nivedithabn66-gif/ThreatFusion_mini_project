import assert from 'node:assert/strict';

const memStore = {};
let dynamicRules = [];

globalThis.chrome = {
  runtime: {
    id: 'test-ext-id',
    getURL: (p) => `chrome-extension://test-ext-id/${p}`,
  },
  storage: {
    local: {
      async get(key) {
        return { [key]: memStore[key] };
      },
      async set(obj) {
        Object.assign(memStore, obj);
      },
    },
  },
  declarativeNetRequest: {
    async getDynamicRules() {
      return [...dynamicRules];
    },
    async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
      const rem = new Set(removeRuleIds);
      dynamicRules = dynamicRules.filter((r) => !rem.has(r.id)).concat(addRules);
    },
  },
  action: {
    async setBadgeText() {},
    async setBadgeBackgroundColor() {},
  },
};

let fetchCalls = [];
let mockMode = 'normal';

globalThis.fetch = async (url, opts) => {
  fetchCalls.push({ url, opts });
  if (mockMode === 'unavailable') {
    throw new Error('ECONNREFUSED');
  }
  if (mockMode === 'malformed') {
    return { ok: true, status: 200, async json() { return { classification: 'INVALID_STATE' }; } };
  }
  if (url.endsWith('/api/url/verify')) {
    const body = JSON.parse(opts.body);
    let cls = 'SAFE';
    let risk = 8.0;
    let restriction = null;
    if (body.url.includes('phishing-fixture.example')) {
      cls = 'MALICIOUS';
      risk = 98.0;
    } else if (body.url.includes('restricted-in.example') && body.country_code === 'IN') {
      cls = 'GOVERNMENT_RESTRICTED';
      risk = 12.0;
      restriction = { authority: 'MeitY', order_reference: 'IT-69A-01', scope: 'domain' };
    } else if (body.url.includes('whatsapp-account-verification.example') || body.url.includes('github.com/login') || body.url.includes('hitv.app') || body.url.includes('castleapp.com')) {
      cls = 'UNVERIFIED';
      risk = body.url.includes('hitv.app') || body.url.includes('castleapp.com') ? 15.0 : 88.0;
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          url: body.url,
          classification: cls,
          reason: `Classification=${cls}`,
          evidence_sources: ['url_v3_lr'],
          applicable_jurisdiction: { country_code: body.country_code || 'UNKNOWN' },
          restriction_details: restriction,
          model_version: 'url_v3_lr',
          ml_risk: { prediction: risk >= 70 ? 'PHISHING' : 'BENIGN', risk_score: risk, confidence: 0.9, reasons: [] },
        };
      },
    };
  }
  if (url.endsWith('/api/url/scan')) {
    return {
      ok: true,
      status: 200,
      async json() {
        return { module: 'url', prediction: 'PHISHING', risk_score: 96.0, confidence: 0.96, reasons: ['IP'], model_version: 'url_v3_lr' };
      },
    };
  }
  if (url.endsWith('/api/email/scan')) {
    const body = JSON.parse(opts.body);
    const combined = `${body.subject || ''} ${body.body || ''}`.toLowerCase();
    const isPhishFixture = combined.includes('phishing-fixture') || combined.includes('claim your prize now');
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          module: 'email',
          prediction: isPhishFixture ? 'PHISHING' : 'LEGITIMATE',
          risk_score: isPhishFixture ? 94.0 : 9.0,
          confidence: isPhishFixture ? 0.94 : 0.91,
          reasons: isPhishFixture ? ['Phishing indicator detected by ML'] : ['Legitimate email pattern'],
          model_version: 'email_tfidf_lr_v1',
        };
      },
    };
  }
  return { ok: false, status: 500, async json() { return { error: 'Mock error' }; } };
};

const { isScannableUrl, analyzeUrlWithCache, normalizeVerificationDecision } = await import('../services/url_analyzer.js');
const { analyzeEmailContent, classifyEmailAnalysis } = await import('../services/email_analyzer.js');
const { appendEmailAlert, getEmailAlerts, getEmailStats, saveSettings } = await import('../services/storage_service.js');
const {
  installDynamicBlockRule,
  getDynamicBlockRules,
  clearAllDynamicRules,
  cleanupStaleDynamicRules,
} = await import('../background/rule_manager.js');
const { evaluateEmailPayload, evaluateUrlForTab, recordEmailMovedToSpam } = await import('../background/protection_manager.js');

await saveSettings({ countryCode: 'IN', protectionEnabled: true, urlScanningEnabled: true, blockMaliciousLinks: true, customBlockedDomains: [] });

// 1. SAFE websites -> allowed, 0 DNR rules
assert.equal(isScannableUrl('chrome://extensions'), false);
const safeRes = await evaluateUrlForTab('https://web.whatsapp.com/', 1);
assert.equal(safeRes.classification, 'SAFE');
assert.equal(safeRes.isThreat, false);
assert.equal((await getDynamicBlockRules()).length, 0);

// 2. UNVERIFIED with high risk (>75%) blocks preview with NOT SAFE warning (0 permanent DNR rules)
const unvRes = await evaluateUrlForTab('https://whatsapp-account-verification.example/login', 2);
assert.equal(unvRes.classification, 'UNVERIFIED');
assert.equal(unvRes.blocking_reason, 'HIGH_RISK_THRESHOLD_EXCEEDED');
assert.equal(unvRes.isThreat, true);
assert.ok(unvRes.warningUrl);
assert.equal((await getDynamicBlockRules()).length, 0);

// With blockHighRiskSites=false, UNVERIFIED >75% is allowed with caution
await saveSettings({ blockHighRiskSites: false });
const authRes = await evaluateUrlForTab('https://github.com/login', 3);
assert.equal(authRes.classification, 'UNVERIFIED');
assert.equal(authRes.isThreat, false);
assert.equal((await getDynamicBlockRules()).length, 0);
await saveSettings({ blockHighRiskSites: true });

// 3. MALICIOUS & GOVERNMENT_RESTRICTED -> creates DNR rules
const malRes = await evaluateUrlForTab('https://phishing-fixture.example/login', 4);
assert.equal(malRes.classification, 'MALICIOUS');
assert.equal(malRes.isThreat, true);
assert.equal((await getDynamicBlockRules()).length, 1);

const govRes = await evaluateUrlForTab('https://restricted-in.example/', 5);
assert.equal(govRes.classification, 'GOVERNMENT_RESTRICTED');
assert.equal(govRes.isThreat, true);
assert.equal((await getDynamicBlockRules()).length, 2);

// 4. Stale/expired & jurisdiction-changed DNR cleanup
await installDynamicBlockRule('https://old-exp.example/', {
  classification: 'MALICIOUS',
  model_version: 'url_v3_lr',
  expires_at: new Date(Date.now() - 5000).toISOString(),
});
const cleaned = await cleanupStaleDynamicRules('url_v3_lr', 'US'); // removes expired + IN-only GOV_RESTRICTED
assert.equal(cleaned, 2);
assert.equal((await getDynamicBlockRules()).length, 1);
await clearAllDynamicRules();

// 5. Cache invalidation on model version change and TTL expiration
fetchCalls = [];
await analyzeUrlWithCache('https://web.whatsapp.com/');
assert.equal(fetchCalls.length, 0); // cached
memStore.tf_url_cache['IN::https://web.whatsapp.com/'].result.model_version = 'url_v2_lr';
await analyzeUrlWithCache('https://web.whatsapp.com/');
assert.equal(fetchCalls.length, 1);

// 6. Backend unavailable & malformed response handling
mockMode = 'unavailable';
const offRes = await evaluateUrlForTab('https://example.org/offline', 6);
assert.equal(offRes.status, 'UNAVAILABLE');
assert.equal(offRes.prediction, 'NOT_SCANNED');
mockMode = 'malformed';
await assert.rejects(() => analyzeUrlWithCache('https://example.org/bad-resp'));
assert.throws(() => normalizeVerificationDecision({ classification: 'BAD' }));
mockMode = 'normal';

// 7. Email privacy & no raw body stored
await saveSettings({ emailScanningConsent: false });
const noCon = await analyzeEmailContent({ subject: 'S', body: 'Private', links: ['https://example.org'] });
assert.equal(noCon.emailResult, null);
await appendEmailAlert({ subjectPreview: 'S', body: 'NOPE', prediction: 'PHISHING', risk_score: 91 });
assert.equal('body' in (await getEmailAlerts())[0], false);

// 8. Email consent enabled + phishing classification + API failure handling
await saveSettings({ emailScanningConsent: true, protectionEnabled: true, urlScanningEnabled: true });
const conRes = await analyzeEmailContent({
  subject: 'Urgent Account Verify',
  body: 'Click https://phishing-fixture.example/login immediately',
  links: ['https://phishing-fixture.example/login'],
});
assert.equal(conRes.status, 'SCANNED');
assert.equal(conRes.classification, 'MALICIOUS');
assert.equal(conRes.linkResults[0].classification, 'MALICIOUS');

// 9. Duplicate DNR rule prevention
await clearAllDynamicRules();
await installDynamicBlockRule('https://phishing-fixture.example/login', { classification: 'MALICIOUS', model_version: 'url_v3_lr' });
await installDynamicBlockRule('https://phishing-fixture.example/login', { classification: 'MALICIOUS', model_version: 'url_v3_lr' });
assert.equal((await getDynamicBlockRules()).length, 1);
await clearAllDynamicRules();

// 10. VPN / UNKNOWN jurisdiction behavior
fetchCalls = [];
await saveSettings({ countryCode: 'UNKNOWN', vpnMode: true, protectionEnabled: true, urlScanningEnabled: true });
const vpnGovRes = await evaluateUrlForTab('https://restricted-in.example/vpn-check', 7);
assert.equal(vpnGovRes.classification, 'SAFE');
assert.equal(JSON.parse(fetchCalls[0].opts.body).vpn_detected, true);
assert.equal(JSON.parse(fetchCalls[0].opts.body).country_code, 'UNKNOWN');

// 11. Protection disabled state
await saveSettings({ protectionEnabled: false });
const disRes = await evaluateUrlForTab('https://phishing-fixture.example/disabled-test', 8);
assert.equal(disRes.status, 'DISABLED');
assert.equal(disRes.prediction, 'NOT_SCANNED');
assert.equal((await getDynamicBlockRules()).length, 0);

// 12. Manifest V3 asset integrity & zero-secrets audit
const fs = await import('node:fs');
const path = await import('node:path');
const { fileURLToPath } = await import('node:url');
const extRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const manifest = JSON.parse(fs.readFileSync(path.join(extRoot, 'manifest.json'), 'utf8'));
assert.equal(manifest.manifest_version, 3);

const referencedFiles = [
  ...Object.values(manifest.icons || {}),
  ...Object.values(manifest.action?.default_icon || {}),
  manifest.background?.service_worker,
  manifest.action?.default_popup,
  ...(manifest.content_scripts || []).flatMap((cs) => cs.js || []),
  ...(manifest.web_accessible_resources || []).flatMap((war) => war.resources || []),
].filter(Boolean);

for (const rel of referencedFiles) {
  assert.equal(fs.existsSync(path.join(extRoot, rel)), true, `Missing manifest asset: ${rel}`);
}

const walkFiles = (dir) => {
  let out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory() && ent.name !== 'tests') out = out.concat(walkFiles(full));
    else if (ent.isFile() && /\.(js|html|json|css)$/i.test(ent.name)) out.push(full);
  }
  return out;
};

for (const file of walkFiles(extRoot)) {
  const txt = fs.readFileSync(file, 'utf8');
  assert.equal(/AIza[0-9A-Za-z_-]{20,}/.test(txt), false, `API key pattern found in ${file}`);
  assert.equal(/X-API-Key/i.test(txt), false, `Shared secret header found in ${file}`);
}

// 13. Classification policy: ML-only suspicion -> UNVERIFIED (not MALICIOUS); verified malicious URL -> MALICIOUS
const mlOnlyPolicy = classifyEmailAnalysis({
  emailResult: { prediction: 'PHISHING', risk_score: 91, reasons: ['Urgent'] },
  linkResults: [],
  emailScanningConsent: true,
});
assert.equal(mlOnlyPolicy.classification, 'UNVERIFIED');
assert.equal(mlOnlyPolicy.emailClassification, 'PHISHING');
assert.equal(mlOnlyPolicy.urlClassification, 'NOT_SCANNED');

const verifiedUrlPolicy = classifyEmailAnalysis({
  emailResult: { prediction: 'LEGITIMATE', risk_score: 12, reasons: [] },
  linkResults: [{ url: 'https://phishing-fixture.example/login', classification: 'MALICIOUS', risk_score: 98 }],
  emailScanningConsent: true,
});
assert.equal(verifiedUrlPolicy.classification, 'MALICIOUS');
assert.equal(verifiedUrlPolicy.urlClassification, 'MALICIOUS');

const timeoutPolicy = classifyEmailAnalysis({
  emailResult: null,
  linkResults: [],
  emailScanningConsent: true,
  scanError: 'Backend request timed out after 8000ms',
});
assert.equal(timeoutPolicy.classification, 'SCAN_UNAVAILABLE');

// 14. Email stats tracking & Move to Spam counter
await saveSettings({ protectionEnabled: true, emailScanningConsent: true, autoInboxScanEnabled: true, urlScanningEnabled: true });
await evaluateEmailPayload({
  messageKey: 'gmail:unit-test-1',
  subject: 'Urgent verify',
  snippet: 'Check link',
  links: ['https://phishing-fixture.example/login'],
  scanScope: 'inbox_preview',
});
await recordEmailMovedToSpam();
const unitStats = await getEmailStats();
assert.ok(unitStats.emailsScanned >= 1);
assert.ok(unitStats.suspiciousEmailsDetected >= 1);
assert.ok(unitStats.emailsMovedToSpam >= 1);

// 14b. Default-blocklist migration: missing defaults are seeded once; user removal is respected after seeding
{
  const { getSettings: gs, saveSettings: ss, DEFAULT_CUSTOM_BLOCKED_DOMAINS: defs } = await import('../services/storage_service.js');
  // Simulate pre-migration stored settings with empty custom blocklist
  memStore.tf_settings = { protectionEnabled: true, urlScanningEnabled: true, customBlockedDomains: [], blocklistDefaultsSeeded: false };
  const migrated = await gs();
  assert.equal(migrated.blocklistDefaultsSeeded, true);
  assert.equal(migrated.customBlockedDomains.length, defs.length);
  assert.ok(migrated.customBlockedDomains.some((d) => d.domain === 'hitv.app'));
  assert.ok(migrated.customBlockedDomains.some((d) => d.domain === 'castleapp.com'));

  // User removes a default domain -> must NOT be re-seeded
  const afterRemove = migrated.customBlockedDomains.filter((d) => d.domain !== 'hitv.app');
  await ss({ customBlockedDomains: afterRemove, blocklistDefaultsSeeded: true });
  const afterGet = await gs();
  assert.equal(afterGet.customBlockedDomains.some((d) => d.domain === 'hitv.app'), false);
  assert.equal(afterGet.customBlockedDomains.some((d) => d.domain === 'castleapp.com'), true);

  // Seed flag missing but defaults absent (upgrade edge case): re-seed missing defaults once
  memStore.tf_settings = { protectionEnabled: true, urlScanningEnabled: true, customBlockedDomains: [{ domain: 'customonly.example', includeSubdomains: true }], blocklistDefaultsSeeded: false };
  const reseeded = await gs();
  assert.ok(reseeded.customBlockedDomains.some((d) => d.domain === 'hitv.app'));
  assert.ok(reseeded.customBlockedDomains.some((d) => d.domain === 'castleapp.com'));
  assert.ok(reseeded.customBlockedDomains.some((d) => d.domain === 'customonly.example'));
  assert.equal(reseeded.blocklistDefaultsSeeded, true);
}

// 15. Custom blocklist (hitv.app, castleapp.com), configurable UNVERIFIED blocking, and DNR sync
const { syncCustomDomainDnrRules, syncAllBlockingRules, pruneExpiredTemporaryAllowRules } = await import('../background/rule_manager.js');
const { markUrlAllowOnce } = await import('../background/protection_manager.js');
const { matchCustomBlockedDomain, getSettings: getExtSettings } = await import('../services/storage_service.js');

await clearAllDynamicRules();
await saveSettings({
  protectionEnabled: true,
  urlScanningEnabled: true,
  blockMaliciousLinks: true,
  blockGovernmentRestricted: true,
  blockSuspiciousSites: false,
  blockUnverifiedSites: false,
  customBlockedDomains: [
    { domain: 'hitv.app', includeSubdomains: true },
    { domain: 'castleapp.com', includeSubdomains: true },
  ],
});

// Exact & subdomain match vs unrelated partial-string domains
assert.ok(matchCustomBlockedDomain('hitv.app', [{ domain: 'hitv.app', includeSubdomains: true }]));
assert.ok(matchCustomBlockedDomain('www.hitv.app', [{ domain: 'hitv.app', includeSubdomains: true }]));
assert.equal(matchCustomBlockedDomain('not-hitv.app', [{ domain: 'hitv.app', includeSubdomains: true }]), null);
assert.equal(matchCustomBlockedDomain('hitv.app.attacker.com', [{ domain: 'hitv.app', includeSubdomains: true }]), null);

// Custom DNR sync installs 2 rules without duplicates
const customCount = await syncCustomDomainDnrRules(await getExtSettings());
assert.equal(customCount, 2);
const customCountAgain = await syncCustomDomainDnrRules(await getExtSettings());
assert.equal(customCountAgain, 2);
assert.equal((await getDynamicBlockRules()).length, 2);

// hitv.app, www.hitv.app, castleapp.com, www.castleapp.com, and NetMirror fixture -> BLOCKED even when backend is unavailable
mockMode = 'unavailable';
for (const blockedTarget of [
  'https://hitv.app/',
  'http://www.hitv.app/watch',
  'https://castleapp.com/',
  'https://www.castleapp.com/download',
]) {
  const bRes = await evaluateUrlForTab(blockedTarget, 91);
  assert.equal(bRes.classification, 'UNVERIFIED');
  assert.equal(bRes.blocking_reason, 'USER_CONFIGURED_BLOCKLIST');
  assert.equal(bRes.isThreat, true);
}

// Controlled NetMirror test fixture added via dashboard -> BLOCKED; domain in query parameter -> NOT blocked
await saveSettings({
  customBlockedDomains: [
    { domain: 'hitv.app', includeSubdomains: true },
    { domain: 'castleapp.com', includeSubdomains: true },
    { domain: 'netmirror-fixture.example', includeSubdomains: true },
  ],
});
assert.equal((await evaluateUrlForTab('https://netmirror-fixture.example/', 92)).isThreat, true);
assert.equal((await evaluateUrlForTab('https://search.example/?q=hitv.app', 92)).blocking_reason, undefined);
assert.equal(matchCustomBlockedDomain('search.example', [{ domain: 'hitv.app', includeSubdomains: true }]), null);
mockMode = 'normal';

// cleanupStaleDynamicRules preserves USER_CONFIGURED_BLOCKLIST rules while purging obsolete UNVERIFIED rules
await syncCustomDomainDnrRules(await getExtSettings());
const beforeCleanupCount = (await getDynamicBlockRules()).length;
assert.equal(beforeCleanupCount, 3);
await installDynamicBlockRule('https://www.youtube.com/', {
  classification: 'UNVERIFIED',
  model_version: 'url_v3_lr',
});
const purgedUnv = await cleanupStaleDynamicRules('url_v3_lr', 'IN', (await getExtSettings()).customBlockedDomains);
assert.ok(purgedUnv >= 1);
assert.equal((await getDynamicBlockRules()).length, 3);

// DNR failure resilience: updateDynamicRules throwing does not crash syncCustomDomainDnrRules
const origUpdateRules = globalThis.chrome.declarativeNetRequest.updateDynamicRules;
globalThis.chrome.declarativeNetRequest.updateDynamicRules = async () => { throw new Error('DNR quota exceeded'); };
const failSafeCount = await syncCustomDomainDnrRules(await getExtSettings());
assert.equal(failSafeCount, 0);
globalThis.chrome.declarativeNetRequest.updateDynamicRules = origUpdateRules;

// Continue Anyway (allowOnce) permits temporary access
markUrlAllowOnce('https://hitv.app/');
const hitvAllowed = await evaluateUrlForTab('https://hitv.app/', 93);
assert.equal(hitvAllowed.isThreat, false);

// UNVERIFIED with Strict Mode OFF or ON -> ALLOW WITH WARNING (never blocked, 0 DNR rules)
const legitStrictUrls = [
  'https://www.youtube.com/',
  'https://youtube.com/',
  'https://www.google.com/',
  'https://www.microsoft.com/',
  'https://github.com/',
  'https://www.wikipedia.org/',
  'https://www.amazon.in/',
];
for (const strictVal of [false, true]) {
  await saveSettings({ blockUnverifiedSites: strictVal, blockSuspiciousSites: strictVal });
  for (const legitUrl of legitStrictUrls) {
    const res = await evaluateUrlForTab(legitUrl, 94);
    assert.equal(res.isThreat, false, `Strict Mode (${strictVal}) must NOT block ${legitUrl}`);
  }
}

// Custom blocklist remains enforced even when URL scanning toggle is OFF (protection still ON)
await saveSettings({
  protectionEnabled: true,
  urlScanningEnabled: false,
  customBlockedDomains: [
    { domain: 'hitv.app', includeSubdomains: true },
    { domain: 'castleapp.com', includeSubdomains: true },
  ],
});
const syncOffScan = await syncCustomDomainDnrRules(await getExtSettings());
assert.equal(syncOffScan, 2);
mockMode = 'unavailable';
// hitv.app was allow-onced earlier in this test; use castleapp.com to verify fresh block behavior.
const castleWithUrlScanOff = await evaluateUrlForTab('https://castleapp.com/', 95);
assert.equal(castleWithUrlScanOff.blocking_reason, 'USER_CONFIGURED_BLOCKLIST');
assert.equal(castleWithUrlScanOff.isThreat, true);
const ytWithUrlScanOff = await evaluateUrlForTab('https://www.youtube.com/watch?v=test', 96);
assert.equal(ytWithUrlScanOff.isThreat, false);
assert.equal(ytWithUrlScanOff.status, 'DISABLED'); // non-custom URL scanning disabled
mockMode = 'normal';

// Disabling protection clears custom DNR rules
await saveSettings({ protectionEnabled: false, urlScanningEnabled: true });
await syncCustomDomainDnrRules(await getExtSettings());
assert.equal((await getDynamicBlockRules()).length, 0);
// 17. syncAllBlockingRules authoritative report + allow-rule persistence/cleanup + bad-entry handling
await clearAllDynamicRules();
await saveSettings({
  protectionEnabled: true,
  urlScanningEnabled: true,
  customBlockedDomains: [
    { domain: 'hitv.app', includeSubdomains: true },
    { domain: 'bad domain value', includeSubdomains: true },
    { domain: 'castleapp.com', includeSubdomains: true },
  ],
});
const syncReport = await syncAllBlockingRules();
assert.equal(syncReport.ok, true);
assert.equal(syncReport.customRuleCount, 2);
assert.equal(syncReport.activeCustomDomains.some((d) => d.domain === 'hitv.app'), true);
assert.equal(syncReport.activeCustomDomains.some((d) => d.domain === 'castleapp.com'), true);
assert.equal(syncReport.activeCustomDomains.some((d) => d.domain === 'bad domain value'), false);

const { installTemporaryAllowRule } = await import('../background/rule_manager.js');
const allowRuleId = await installTemporaryAllowRule('https://hitv.app/', 60 * 60 * 1000);
assert.ok(typeof allowRuleId === 'number');
const rulesAfterAllow = await getDynamicBlockRules();
assert.equal(rulesAfterAllow.some((r) => r.id === allowRuleId && r.action?.type === 'allow'), true);
// Expire allow rule and ensure sync/prune removes it.
memStore.tf_allow_expiries[String(allowRuleId)].expiresAt = Date.now() - 1000;
const pruned = await pruneExpiredTemporaryAllowRules();
assert.ok(pruned >= 1);
const rulesAfterPrune = await getDynamicBlockRules();
assert.equal(rulesAfterPrune.some((r) => r.id === allowRuleId), false);
assert.equal(rulesAfterPrune.filter((r) => r.id >= 2000 && r.id < 2500).length, 2);

// Duplicate custom entries should not create duplicate rules
await saveSettings({
  protectionEnabled: true,
  urlScanningEnabled: true,
  customBlockedDomains: [
    { domain: 'hitv.app', includeSubdomains: true },
    { domain: 'https://hitv.app/path', includeSubdomains: true },
    { domain: 'castleapp.com', includeSubdomains: true },
  ],
});
const dedupReport = await syncAllBlockingRules();
assert.equal(dedupReport.customRuleCount, 2);
assert.equal((await getDynamicBlockRules()).filter((r) => r.id >= 2000 && r.id < 2500).length, 2);

// 16. Run full Gmail DOM fixture suite (15 pre-open/inbox/deep-scan scenarios)
const { runGmailPreOpenSuite } = await import('./gmail_dom_fixture.mjs');
await runGmailPreOpenSuite();

// 17. Email 7-category explainable verdict, actual checksCompleted, and Move-to-Trash stats
const { recordEmailMovedToTrash } = await import('../background/protection_manager.js');
await saveSettings({ protectionEnabled: true, emailScanningConsent: true, urlScanningEnabled: true, telemetryEnabled: false });
const genuineRes = await analyzeEmailContent({
  sender: { name: 'Team Sync', email: 'team@company.example' },
  subject: 'Weekly Sprint Notes',
  body: 'Meeting agenda for Thursday.',
});
assert.equal(genuineRes.emailCategory, 'GENUINE');
assert.equal(genuineRes.checksCompleted.find((c) => c.id === 'content').completed, true);

await saveSettings({ emailScanningConsent: false });
const noConChecks = await analyzeEmailContent({
  sender: { name: 'Alert', email: 'alert@company.example' },
  subject: 'Notice',
  body: 'Private body',
});
assert.equal(noConChecks.checksCompleted.find((c) => c.id === 'content').completed, false);

await recordEmailMovedToTrash();
const statsWithTrash = await getEmailStats();
assert.ok(statsWithTrash.emailsMovedToTrash >= 1);

// 18. ADVERTISEMENT classification, sponsored third-party sender non-impersonation, and LEGITIMATE + UNVERIFIED link handling
await saveSettings({ protectionEnabled: true, emailScanningConsent: true, urlScanningEnabled: true, telemetryEnabled: false });
const adRes = await analyzeEmailContent({
  sender: { name: 'Student AI Bootcamp - Sponsored by Amazon AWS', email: 'opp@unstop.events' },
  subject: 'Reminder: Build AI Agents Tomorrow',
  body: 'Join our sponsored workshop! Unsubscribe or manage alerts anytime.',
  links: ['https://unverified-tracker.example/click'],
});
assert.equal(adRes.classification, 'SAFE');
assert.equal(adRes.emailCategory, 'ADVERTISEMENT');
assert.equal(adRes.isAdvertisement, true);
assert.equal(adRes.reasons.some((r) => r.includes('Display name references')), false);

const legitUnverifiedLinkPolicy = classifyEmailAnalysis({
  emailResult: { prediction: 'LEGITIMATE', risk_score: 24.6, confidence: 0.75 },
  linkResults: [{ url: 'https://tracker.example/r', classification: 'UNVERIFIED' }],
  emailScanningConsent: true,
});
assert.equal(legitUnverifiedLinkPolicy.classification, 'SAFE');

// 19. Persistent False-Positive allowlist across sessions
const { addFalsePositiveAllowlistEntry, removeFalsePositiveAllowlistEntry } = await import('../services/storage_service.js');
await addFalsePositiveAllowlistEntry('https://phishing-fixture.example/login');
const fpAllowedRes = await evaluateUrlForTab('https://phishing-fixture.example/login', 97);
assert.equal(fpAllowedRes.classification, 'SAFE');
assert.equal(fpAllowedRes.user_label, 'LEGITIMATE');
assert.equal(fpAllowedRes.risk_score, 0);
assert.equal(fpAllowedRes.isThreat, false);
await removeFalsePositiveAllowlistEntry('https://phishing-fixture.example/login');

console.log('ALL_EXTENSION_UNIT_TESTS_PASSED');





