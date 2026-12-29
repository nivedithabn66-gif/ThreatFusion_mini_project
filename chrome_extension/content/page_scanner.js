/**
 * Page-level URL scanner and full-webpage rescan with transparent scanline overlay.
 */
(() => {
  if (window.__tfPageScannerLoaded) return;
  window.__tfPageScannerLoaded = true;

  const url = window.location.href;
  if (!url.startsWith('http://') && !url.startsWith('https://')) return;

  const OVERLAY_ID = 'tf-page-scan-overlay';
  const STYLE_ID = 'tf-page-scan-styles';

  function sendRuntimeMsg(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(payload, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
            return;
          }
          resolve(resp || { ok: false, error: 'Empty response' });
        });
      } catch (err) {
        resolve({ ok: false, error: err?.message || 'Extension context invalidated' });
      }
    });
  }

  function ensureScanStyles() {
    if (document.getElementById(STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = STYLE_ID;
    style.textContent = `
      @keyframes tf-page-scanline-sweep {
        0% { transform: translateY(-10vh); opacity: 0; }
        12% { opacity: 0.95; }
        88% { opacity: 0.95; }
        100% { transform: translateY(108vh); opacity: 0; }
      }
      #${OVERLAY_ID} {
        position: fixed;
        inset: 0;
        z-index: 2147483645;
        pointer-events: none;
        background: rgba(2, 6, 23, 0.28);
        backdrop-filter: blur(2.5px);
        -webkit-backdrop-filter: blur(2.5px);
        overflow: hidden;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      }
      #${OVERLAY_ID} .tf-page-scan-beams {
        position: absolute;
        inset: 0;
        overflow: hidden;
      }
      #${OVERLAY_ID} .tf-page-scan-line {
        position: absolute;
        left: 0;
        right: 0;
        height: 3px;
        background: linear-gradient(90deg,
          transparent 0%,
          rgba(56, 189, 248, 0.22) 15%,
          rgba(56, 189, 248, 0.95) 50%,
          rgba(56, 189, 248, 0.22) 85%,
          transparent 100%);
        box-shadow: 0 0 18px 4px rgba(56, 189, 248, 0.5), 0 0 42px 10px rgba(37, 99, 235, 0.24);
        animation: tf-page-scanline-sweep 1.8s linear infinite;
      }
      #${OVERLAY_ID} .tf-page-scan-line.beam-2 {
        height: 2px;
        opacity: 0.72;
        animation-duration: 2.3s;
        animation-delay: -0.75s;
        background: linear-gradient(90deg,
          transparent 0%,
          rgba(125, 211, 252, 0.16) 20%,
          rgba(186, 230, 253, 0.9) 50%,
          rgba(125, 211, 252, 0.16) 80%,
          transparent 100%);
      }
      #${OVERLAY_ID} .tf-page-scan-line.beam-3 {
        height: 2px;
        opacity: 0.5;
        animation-duration: 2.8s;
        animation-delay: -1.4s;
      }
      #${OVERLAY_ID} .tf-page-scan-pill {
        position: fixed;
        top: 18px;
        left: 50%;
        transform: translateX(-50%);
        display: inline-flex;
        align-items: center;
        gap: 10px;
        padding: 9px 18px;
        border-radius: 999px;
        background: rgba(15, 23, 42, 0.84);
        border: 1px solid rgba(56, 189, 248, 0.45);
        color: #f8fafc;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.04em;
        box-shadow: 0 12px 32px rgba(2, 6, 23, 0.45);
      }
      #${OVERLAY_ID} .tf-page-scan-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #38bdf8;
        box-shadow: 0 0 10px #38bdf8;
      }
    `;
    (document.head || document.documentElement).appendChild(style);
  }

  function showPageScanOverlay(statusText = 'THREATFUSION AI • SCANNING ENTIRE WEBPAGE...') {
    ensureScanStyles();
    removePageScanOverlay();

    const overlay = document.createElement('div');
    overlay.id = OVERLAY_ID;
    overlay.setAttribute('id', OVERLAY_ID);

    const beams = document.createElement('div');
    beams.className = 'tf-page-scan-beams';
    for (const cls of ['beam-1', 'beam-2', 'beam-3']) {
      const line = document.createElement('div');
      line.className = `tf-page-scan-line ${cls}`;
      beams.appendChild(line);
    }

    const pill = document.createElement('div');
    pill.className = 'tf-page-scan-pill';
    const dot = document.createElement('span');
    dot.className = 'tf-page-scan-dot';
    const text = document.createElement('span');
    text.id = 'tf-page-scan-status';
    text.textContent = statusText;
    pill.appendChild(dot);
    pill.appendChild(text);

    overlay.appendChild(beams);
    overlay.appendChild(pill);
    (document.body || document.documentElement).appendChild(overlay);
  }

  function updatePageScanStatus(statusText) {
    const el = document.getElementById('tf-page-scan-status');
    if (el) el.textContent = statusText;
  }

  function removePageScanOverlay() {
    const existing = document.getElementById(OVERLAY_ID);
    if (existing) existing.remove();
  }

  function collectUniquePageLinks(limit = 15) {
    const seen = new Set();
    const currentNormalized = window.location.href.split('#')[0];
    const anchors = Array.from(document.querySelectorAll('a[href]'));
    const collected = [];

    for (const anchor of anchors) {
      const rawHref = anchor.getAttribute('href');
      if (!rawHref || rawHref.startsWith('#')) continue;
      let targetUrl;
      try {
        targetUrl = new URL(rawHref, window.location.href).toString().split('#')[0];
      } catch {
        continue;
      }
      if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) continue;
      if (targetUrl === currentNormalized || seen.has(targetUrl)) continue;
      try {
        const parsed = new URL(targetUrl);
        if ((parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') && (parsed.port === '5000' || parsed.port === '5173')) {
          continue;
        }
      } catch {
        continue;
      }
      seen.add(targetUrl);
      collected.push({ url: targetUrl, anchor });
      if (collected.length >= limit) break;
    }
    return collected;
  }

  async function rescanEntireWebpage() {
    const startedAt = Date.now();
    showPageScanOverlay('THREATFUSION AI • RESCANNING ENTIRE WEBPAGE...');

    try {
      const currentUrl = window.location.href;
      const urlResp = await sendRuntimeMsg({
        type: 'TF_SCAN_URL',
        url: currentUrl,
        includeExplanation: true,
        actionType: 'popup_rescan',
        forceRescan: true,
      });

      const links = collectUniquePageLinks(15);
      let threatsFound = 0;
      if (links.length > 0) {
        updatePageScanStatus(`THREATFUSION AI • SCANNING PAGE & ${links.length} LINKS...`);
        const batchSize = 5;
        for (let i = 0; i < links.length; i += batchSize) {
          const batch = links.slice(i, i + batchSize);
          const results = await Promise.all(
            batch.map(({ url: linkUrl }) =>
              sendRuntimeMsg({
                type: 'TF_SCAN_URL',
                url: linkUrl,
                includeExplanation: false,
                actionType: 'page_rescan',
                forceRescan: true,
              })
            )
          );
          results.forEach((res, idx) => {
            const anchor = batch[idx]?.anchor;
            const data = res?.data;
            const cls = String(data?.classification || data?.prediction || '').toUpperCase();
            if (res?.ok && (data?.isThreat || cls === 'MALICIOUS' || cls === 'PHISHING' || cls === 'GOVERNMENT_RESTRICTED')) {
              threatsFound += 1;
              if (anchor) {
                anchor.style.outline = '2px solid #dc2626';
                anchor.style.outlineOffset = '2px';
                anchor.setAttribute('data-tf-flagged', 'true');
                anchor.title = `ThreatFusion AI: ${cls} (Risk ${Number(data?.risk_score ?? 0).toFixed(0)}/100)`;
              }
            }
          });
        }
      }

      let gmailTriggered = false;
      if (window.location.hostname === 'mail.google.com') {
        gmailTriggered = true;
        window.dispatchEvent(new CustomEvent('tf-rescan-gmail-page'));
      }

      const elapsed = Date.now() - startedAt;
      if (elapsed < 950) {
        await new Promise((r) => setTimeout(r, 950 - elapsed));
      }

      if (!urlResp?.ok) {
        return {
          ok: false,
          error: urlResp?.error || 'Backend unavailable',
          pageSummary: { linksScanned: links.length, threatsFound, gmailTriggered },
        };
      }

      const mergedReasons = [...(urlResp.data?.reasons || [])];
      if (links.length > 0) {
        mergedReasons.push(`Full-page rescan checked ${links.length} page link(s); ${threatsFound} threat(s) flagged.`);
      }

      return {
        ok: true,
        data: {
          ...urlResp.data,
          reasons: mergedReasons,
        },
        pageSummary: { linksScanned: links.length, threatsFound, gmailTriggered },
      };
    } finally {
      removePageScanOverlay();
    }
  }

  chrome.runtime?.onMessage?.addListener?.((message, _sender, sendResponse) => {
    if (message?.type !== 'TF_RESCAN_PAGE') return false;
    rescanEntireWebpage()
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: err?.message || 'Page rescan failed' }));
    return true;
  });

  if (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') {
    if (chrome?.runtime?.id) {
      document.documentElement.dataset.tfExtensionPresent = '1';
    }
    window.addEventListener('message', (event) => {
      if (event.source !== window || event.data?.type !== 'TF_OPEN_EXTENSION_DASHBOARD') return;
      if (!chrome?.runtime?.id) {
        delete document.documentElement.dataset.tfExtensionPresent;
        window.postMessage({ type: 'TF_OPEN_EXTENSION_DASHBOARD_ACK', ok: false }, window.location.origin);
        return;
      }
      sendRuntimeMsg({
        type: 'TF_OPEN_EXTENSION_DASHBOARD',
        target: event.data?.target || 'url',
      }).then((res) => {
        if (!res?.ok) {
          delete document.documentElement.dataset.tfExtensionPresent;
        }
        window.postMessage(
          { type: 'TF_OPEN_EXTENSION_DASHBOARD_ACK', ok: Boolean(res?.ok) },
          window.location.origin
        );
      });
    });
  }

  // Initial page load scan
  sendRuntimeMsg({
    type: 'TF_SCAN_URL',
    url,
    includeExplanation: true,
    actionType: 'page_load',
  });
})();
