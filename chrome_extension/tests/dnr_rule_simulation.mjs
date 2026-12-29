
import assert from 'node:assert/strict';

// Realistic DNR simulation: evaluates urlFilter/regexFilter matching like Chrome does (subset sufficient for our rules).
function urlFilterMatches(urlFilter, url) {
  // Chrome urlFilter supports: ||domain^, |prefix, suffix|, ^ separator, * wildcard
  // We'll implement the subset we use: ||domain^ 
  if (urlFilter.startsWith('||')) {
    const rest = urlFilter.slice(2);
    // rest like 'hitv.app^'
    const caret = rest.indexOf('^');
    const domain = caret >= 0 ? rest.slice(0, caret) : rest;
    const after = caret >= 0 ? rest.slice(caret + 1) : '';
    try {
      const u = new URL(url);
      const host = u.hostname.toLowerCase();
      const scheme = u.protocol; // http: or https:
      if (!(scheme === 'http:' || scheme === 'https:')) return false;
      if (!(host === domain || host.endsWith('.' + domain))) return false;
      // ^ after domain means separator (end, /, ?, #, :, port separator already consumed by URL parse)
      // Since we matched host exactly/ suffix, the next char in URL after host is : / ? # or end - all separators. OK.
      if (after) {
        // not used in our rules
        return url.toLowerCase().includes(after.toLowerCase());
      }
      return true;
    } catch { return false; }
  }
  // plain substring urlFilter (used by installDynamicBlockRule)
  return url.includes(urlFilter);
}

function regexFilterMatches(regexFilter, url) {
  const re = new RE2Shim(regexFilter);
  return re.test(url);
}
// Minimal RE2-like test using JS RegExp (our patterns are RE2-compatible)
class RE2Shim {
  constructor(pat) { this.re = new RegExp(pat); }
  test(s) { return this.re.test(s); }
}

function ruleMatches(rule, url) {
  const cond = rule.condition || {};
  const resourceTypes = cond.resourceTypes || [];
  if (resourceTypes.length && !resourceTypes.includes('main_frame')) return false;
  if (cond.urlFilter) return urlFilterMatches(cond.urlFilter, url);
  if (cond.regexFilter) return regexFilterMatches(cond.regexFilter, url);
  return false;
}

function evaluateDnr(rules, url) {
  // Return highest-priority matching action (allow > block/redirect by priority value)
  let best = null;
  for (const r of rules) {
    if (ruleMatches(r, url)) {
      if (!best || (r.priority || 1) > (best.priority || 1)) best = r;
    }
  }
  return best ? best.action.type : 'allow (no match)';
}

// Mock chrome
const memStore = {};
let dynamicRules = [];
globalThis.chrome = {
  runtime: { id: 'test-ext-id', getURL: (p) => `chrome-extension://test-ext-id/${p}` },
  storage: { local: { async get(key) { return { [key]: memStore[key] }; }, async set(obj) { Object.assign(memStore, obj); } } },
  declarativeNetRequest: {
    async getDynamicRules() { return [...dynamicRules]; },
    async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
      const rem = new Set(removeRuleIds);
      dynamicRules = dynamicRules.filter((r) => !rem.has(r.id)).concat(addRules);
    },
  },
  action: { async setBadgeText() {}, async setBadgeBackgroundColor() {} },
};

const { saveSettings, getSettings, normalizeDomainEntry } = await import('../services/storage_service.js');
const { syncAllBlockingRules } = await import('../background/rule_manager.js');

async function reset() {
  dynamicRules = [];
  for (const k of Object.keys(memStore)) delete memStore[k];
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
    countryCode: 'IN',
    vpnMode: false,
  });
}

function printRules(label) {
  console.log(`\n=== ${label} ===`);
  for (const r of dynamicRules) {
    console.log(JSON.stringify({ id: r.id, priority: r.priority, action: r.action.type, condition: r.condition }));
  }
}

// --- Scenario A: default/custom blocklist installed ---
await reset();
const syncRes = await syncAllBlockingRules();
printRules('AFTER SYNC (custom blocklist)');
console.log('sync result:', JSON.stringify({ ok: syncRes.ok, customRuleCount: syncRes.customRuleCount, active: syncRes.activeCustomDomains.map(d=>d.domain), failed: syncRes.failedDomains }));
assert.equal(syncRes.ok, true);
assert.equal(syncRes.customRuleCount, 2);
assert.deepEqual(syncRes.activeCustomDomains.map(d=>d.domain).sort(), ['castleapp.com','hitv.app']);

// Verify actual installed rules match required domains
const blockedMust = [
  'https://hitv.app/',
  'http://hitv.app/',
  'https://hitv.app/path?q=1',
  'https://www.hitv.app/',
  'https://m.hitv.app/watch?id=1',
  'https://sub.domain.hitv.app/',
  'https://castleapp.com/',
  'http://castleapp.com/',
  'https://www.castleapp.com/download',
  'https://api.castleapp.com/v1',
];
const allowedMust = [
  'https://www.youtube.com/',
  'https://youtube.com/watch?v=abc',
  'https://www.google.com/',
  'https://google.com/search?q=hitv.app',
  'https://github.com/',
  'https://github.com/login',
  'https://www.microsoft.com/',
  'https://microsoft.com/en-us',
  'https://example.com/',
  'https://not-hitv.app/',
  'https://hitv.app.evil.com/',
  'https://castleapp.com.attacker.net/path',
  'https://mycastleapp.com/',
  // similar-looking / partial-string should NOT match
  'https://hitvapps.com/',
  'https://thecastleapp.com/',
];

for (const url of blockedMust) {
  const action = evaluateDnr(dynamicRules, url);
  console.log(`BLOCK? ${action.padEnd(10)} ${url}`);
  assert.equal(action, 'redirect', `MUST BLOCK: ${url}`);
}
for (const url of allowedMust) {
  const action = evaluateDnr(dynamicRules, url);
  console.log(`ALLOW? ${action.padEnd(10)} ${url}`);
  assert.notEqual(action, 'redirect', `MUST NOT BLOCK: ${url}`);
}

// --- Scenario B: add NetMirror-like domain via settings + sync ---
const s = await getSettings();
await saveSettings({ customBlockedDomains: [...s.customBlockedDomains, { domain: 'netmirror.fixtures.example', includeSubdomains: true, addedAt: new Date().toISOString() }] });
const sync2 = await syncAllBlockingRules();
printRules('AFTER ADDING netmirror.fixtures.example');
assert.equal(sync2.ok, true);
assert.equal(sync2.customRuleCount, 3);
assert.equal(evaluateDnr(dynamicRules, 'https://netmirror.fixtures.example/'), 'redirect');
assert.equal(evaluateDnr(dynamicRules, 'https://www.netmirror.fixtures.example/home'), 'redirect');
assert.notEqual(evaluateDnr(dynamicRules, 'https://netmirror.fixtures.example.evil.com/'), 'redirect');

// --- Scenario C: remove domain, sync removes rule ---
await saveSettings({ customBlockedDomains: (await getSettings()).customBlockedDomains.filter(d => d.domain !== 'hitv.app') });
const sync3 = await syncAllBlockingRules();
printRules('AFTER REMOVING hitv.app');
assert.equal(sync3.customRuleCount, 2);
assert.notEqual(evaluateDnr(dynamicRules, 'https://hitv.app/'), 'redirect');
assert.equal(evaluateDnr(dynamicRules, 'https://castleapp.com/'), 'redirect');

// --- Scenario D: re-add hitv.app ---
await saveSettings({ customBlockedDomains: [...(await getSettings()).customBlockedDomains, { domain: 'hitv.app', includeSubdomains: true }] });
const sync4 = await syncAllBlockingRules();
assert.equal(evaluateDnr(dynamicRules, 'https://hitv.app/'), 'redirect');

// --- Scenario E: disable protection clears rules; re-enable restores ---
await saveSettings({ protectionEnabled: false });
const syncOff = await syncAllBlockingRules();
printRules('AFTER DISABLE PROTECTION');
assert.equal(syncOff.installedCount, 0);
assert.equal(evaluateDnr(dynamicRules, 'https://hitv.app/'), 'allow (no match)');

await saveSettings({ protectionEnabled: true });
const syncOn = await syncAllBlockingRules();
printRules('AFTER RE-ENABLE PROTECTION');
assert.equal(syncOn.customRuleCount, 3);
assert.equal(evaluateDnr(dynamicRules, 'https://hitv.app/'), 'redirect');
assert.equal(evaluateDnr(dynamicRules, 'https://castleapp.com/'), 'redirect');
assert.notEqual(evaluateDnr(dynamicRules, 'https://www.youtube.com/'), 'redirect');

// --- Scenario F: empty stored blocklist migration seeds defaults (the real-world bug) ---
for (const k of Object.keys(memStore)) delete memStore[k];
dynamicRules = [];
// Simulate old stored settings where customBlockedDomains was saved as empty before defaults existed
memStore.tf_settings = {
  protectionEnabled: true,
  urlScanningEnabled: true,
  blockMaliciousLinks: true,
  blockGovernmentRestricted: true,
  customBlockedDomains: [],
  blocklistDefaultsSeeded: false,
  countryCode: 'IN',
};
const migratedSettings = await getSettings();
console.log('\n=== MIGRATION RESULT ===');
console.log(JSON.stringify({ seeded: migratedSettings.blocklistDefaultsSeeded, domains: migratedSettings.customBlockedDomains.map(d=>d.domain) }));
assert.equal(migratedSettings.blocklistDefaultsSeeded, true);
assert.ok(migratedSettings.customBlockedDomains.some(d=>d.domain==='hitv.app'));
assert.ok(migratedSettings.customBlockedDomains.some(d=>d.domain==='castleapp.com'));

const syncMigrated = await syncAllBlockingRules();
printRules('AFTER MIGRATION + SYNC');
assert.equal(evaluateDnr(dynamicRules, 'https://hitv.app/'), 'redirect');
assert.equal(evaluateDnr(dynamicRules, 'https://www.hitv.app/'), 'redirect');
assert.equal(evaluateDnr(dynamicRules, 'https://castleapp.com/'), 'redirect');
assert.equal(evaluateDnr(dynamicRules, 'https://www.castleapp.com/'), 'redirect');
assert.notEqual(evaluateDnr(dynamicRules, 'https://www.youtube.com/'), 'redirect');
assert.notEqual(evaluateDnr(dynamicRules, 'https://www.google.com/'), 'redirect');
assert.notEqual(evaluateDnr(dynamicRules, 'https://github.com/'), 'redirect');
assert.notEqual(evaluateDnr(dynamicRules, 'https://www.microsoft.com/'), 'redirect');

// --- Scenario G: user explicitly removed a default after seeding -> must NOT come back ---
await saveSettings({ customBlockedDomains: (await getSettings()).customBlockedDomains.filter(d => d.domain !== 'hitv.app') });
const afterUserRemove = await getSettings();
assert.equal(afterUserRemove.customBlockedDomains.some(d=>d.domain==='hitv.app'), false);
const syncAfterRemove = await syncAllBlockingRules();
assert.notEqual(evaluateDnr(dynamicRules, 'https://hitv.app/'), 'redirect');
assert.equal(evaluateDnr(dynamicRules, 'https://castleapp.com/'), 'redirect');

// --- Scenario H: idempotent sync (no duplicate rules) ---
const countBefore = dynamicRules.length;
await syncAllBlockingRules();
await syncAllBlockingRules();
assert.equal(dynamicRules.length, countBefore);

console.log('\nDNR_RULE_SIMULATION_PASSED');
