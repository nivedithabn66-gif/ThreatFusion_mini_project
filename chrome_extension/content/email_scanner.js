/**
 * Email Phishing Scanner for Gmail (uses ThreatFusionEmailAdapter).
 * Safely builds DOM nodes with textContent (no innerHTML injection) and highlights suspicious links.
 */
(() => {
  if (window.__tfEmailScannerLoaded) return;
  window.__tfEmailScannerLoaded = true;

  let lastSignature = '';
  let debounceTimer = null;

  function renderBanner(mountTarget, payload) {
    if (!mountTarget) return;
    const existing = document.getElementById('tf-email-protection-banner');
    if (existing) existing.remove();

    const banner = document.createElement('div');
    banner.id = 'tf-email-protection-banner';
    banner.style.cssText =
      'margin:10px 0;padding:12px 16px;border-radius:10px;font-family:Inter,system-ui,sans-serif;font-size:13px;line-height:1.45;border:1px solid;display:flex;flex-direction:column;gap:6px;';

    const emailRes = payload.emailResult;
    const suspiciousLinks = (payload.linkResults || []).filter((l) =>
      ['PHISHING', 'MALICIOUS'].includes(String(l.prediction).toUpperCase())
    );
    const isPhishing =
      (emailRes && ['PHISHING', 'MALICIOUS'].includes(String(emailRes.prediction).toUpperCase())) ||
      suspiciousLinks.length > 0;

    if (!payload.emailScanningConsent && !emailRes) {
      banner.style.background = '#eff6ff';
      banner.style.borderColor = '#93c5fd';
      banner.style.color = '#1e3a8a';
      const title = document.createElement('strong');
      title.textContent = 'ThreatFusion AI: Email text scanning is disabled (Privacy Opt-In)';
      const desc = document.createElement('span');
      desc.textContent =
        `Enable "Email Content Scanning Consent" in ThreatFusion Extension Settings to analyze email text. Links checked: ${(payload.linkResults || []).length} (Suspicious: ${suspiciousLinks.length}).`;
      banner.appendChild(title);
      banner.appendChild(desc);
      mountTarget.prepend(banner);
      return;
    }

    if (isPhishing) {
      banner.style.background = '#fef2f2';
      banner.style.borderColor = '#fca5a5';
      banner.style.color = '#991b1b';
    } else {
      banner.style.background = '#ecfdf5';
      banner.style.borderColor = '#6ee7b7';
      banner.style.color = '#065f46';
    }

    const header = document.createElement('strong');
    const riskTxt = emailRes?.risk_score !== undefined ? ` (Risk ${Number(emailRes.risk_score).toFixed(1)}/100)` : '';
    header.textContent = isPhishing
      ? `ThreatFusion AI Warning: Potential Phishing Detected${riskTxt}`
      : `ThreatFusion AI: Email Appears Legitimate${riskTxt}`;
    banner.appendChild(header);

    const reasons = [
      ...(emailRes?.reasons || []),
      ...(suspiciousLinks.length > 0 ? [`${suspiciousLinks.length} suspicious link(s) flagged inside this email.`] : []),
    ];
    if (reasons.length > 0) {
      const detail = document.createElement('div');
      detail.textContent = `Indicators: ${reasons.slice(0, 3).join(' | ')}`;
      banner.appendChild(detail);
    }

    const topFeatures = payload.emailExplanation?.top_features || [];
    if (topFeatures.length > 0) {
      const xaiLine = document.createElement('div');
      xaiLine.style.fontSize = '12px';
      xaiLine.textContent = `Top model tokens (${emailRes?.model_version || 'email_tfidf_lr_v1'}): ${topFeatures
        .slice(0, 5)
        .map((f) => `${f.feature} (${Number(f.contribution).toFixed(2)})`)
        .join(', ')}`;
      banner.appendChild(xaiLine);
    }

    mountTarget.prepend(banner);
  }

  function highlightSuspiciousLinks(linkEls, linkResults) {
    const badUrls = new Set(
      (linkResults || [])
        .filter((r) => ['PHISHING', 'MALICIOUS'].includes(String(r.prediction).toUpperCase()))
        .map((r) => r.url)
    );
    if (badUrls.size === 0) return;

    for (const el of linkEls) {
      const href = el.getAttribute('href');
      if (href && badUrls.has(href)) {
        el.style.outline = '2px solid #dc2626';
        el.style.backgroundColor = 'rgba(220, 38, 38, 0.12)';
        el.style.borderRadius = '4px';
        el.title = 'ThreatFusion AI: Flagged as suspicious/phishing';
      }
    }
  }

  function scanVisibleEmail() {
    const adapter = window.ThreatFusionEmailAdapter;
    if (!adapter || !adapter.isSupportedPage()) return;

    const extracted = adapter.extractOpenEmail();
    if (!extracted) return;

    const sig = `${extracted.subject}::${extracted.body.slice(0, 200)}::${extracted.links.length}`;
    if (sig === lastSignature) return;
    lastSignature = sig;

    chrome.runtime.sendMessage(
      {
        type: 'TF_SCAN_EMAIL',
        subject: extracted.subject,
        body: extracted.body,
        links: extracted.links,
      },
      (resp) => {
        if (chrome.runtime.lastError || !resp?.ok) return;
        const data = resp.data;
        renderBanner(extracted.mountTarget, data);
        highlightSuspiciousLinks(extracted.linkEls, data.linkResults);
      }
    );
  }

  const observer = new MutationObserver(() => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(scanVisibleEmail, 900);
  });

  observer.observe(document.body, { childList: true, subtree: true });
  setTimeout(scanVisibleEmail, 1200);
})();
