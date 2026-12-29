const memStore = {};
let dynamicRules = [];
globalThis.chrome = {
  runtime: { id: 'test-ext-id', getURL: (p) => 'chrome-extension://test-ext-id/' + p },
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
globalThis.fetch = async () => ({ ok:false, status:500, async json(){return{};} });
const { installTemporaryAllowRule, getDynamicBlockRules, pruneExpiredTemporaryAllowRules, syncAllBlockingRules, clearAllDynamicRules } = await import('./chrome_extension/background/rule_manager.js');
const { saveSettings } = await import('./chrome_extension/services/storage_service.js');
await clearAllDynamicRules();
await saveSettings({protectionEnabled:true,urlScanningEnabled:true,customBlockedDomains:[{domain:'hitv.app',includeSubdomains:true},{domain:'bad domain value',includeSubdomains:true},{domain:'castleapp.com',includeSubdomains:true}]});
const syncReport = await syncAllBlockingRules();
console.log('syncReport', {ok:syncReport.ok, customRuleCount:syncReport.customRuleCount, active:syncReport.activeCustomDomains.map(d=>d.domain)});
const allowRuleId = await installTemporaryAllowRule('https://hitv.app/', 60*60*1000);
console.log('allowRuleId', allowRuleId, typeof allowRuleId);
const rulesAfterAllow = await getDynamicBlockRules();
console.log('rulesAfterAllow', rulesAfterAllow.map(r=>({id:r.id,type:r.action?.type,prio:r.priority,domain:r.condition?.urlFilter||r.condition?.regexFilter})));
console.log('hasAllow', rulesAfterAllow.some((r)=>r.id===allowRuleId && r.action?.type==='allow'));
memStore.tf_allow_expiries[String(allowRuleId)].expiresAt = Date.now()-1000;
const pruned = await pruneExpiredTemporaryAllowRules();
console.log('pruned', pruned);
console.log('rulesAfterPrune', (await getDynamicBlockRules()).map(r=>({id:r.id,type:r.action?.type})));
