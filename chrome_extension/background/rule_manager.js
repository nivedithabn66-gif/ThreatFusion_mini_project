/**
 * Dynamic Declarative Net Request (DNR) rule manager for confirmed malicious URLs.
 */

const MIN_RULE_ID = 1000;
const MAX_RULE_ID = 1999;

function hashUrlToRuleId(url) {
  let h = 0;
  for (let i = 0; i < url.length; i += 1) {
    h = (h * 31 + url.charCodeAt(i)) >>> 0;
  }
  return MIN_RULE_ID + (h % (MAX_RULE_ID - MIN_RULE_ID));
}

export async function installDynamicBlockRule(targetUrl, metadata = {}) {
  const ruleId = hashUrlToRuleId(targetUrl);
  const warningParams = new URLSearchParams({
    url: targetUrl,
    prediction: metadata.prediction || 'PHISHING',
    risk_score: String(metadata.risk_score ?? 0),
    model_version: metadata.model_version || 'url_v2_lr',
    reasons: JSON.stringify(metadata.reasons || []),
    timestamp: metadata.timestamp || new Date().toISOString(),
  });

  const redirectUrl = chrome.runtime.getURL(`warning/warning.html?${warningParams.toString()}`);

  const rule = {
    id: ruleId,
    priority: 1,
    action: {
      type: 'redirect',
      redirect: { url: redirectUrl },
    },
    condition: {
      urlFilter: targetUrl,
      resourceTypes: ['main_frame'],
    },
  };

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [ruleId],
    addRules: [rule],
  });
  return ruleId;
}

export async function getDynamicBlockRules() {
  return chrome.declarativeNetRequest.getDynamicRules();
}

export async function clearAllDynamicRules() {
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const ids = existing.map((r) => r.id);
  if (ids.length > 0) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
  }
  return ids.length;
}
