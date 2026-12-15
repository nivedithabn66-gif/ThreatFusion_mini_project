/**
 * Content-script link click interceptor for pre-navigation URL scanning.
 */
(() => {
  if (window.__tfLinkScannerLoaded) return;
  window.__tfLinkScannerLoaded = true;

  function isHttpLink(href) {
    if (!href) return false;
    try {
      const u = new URL(href, window.location.href);
      return u.protocol === 'http:' || u.protocol === 'https:';
    } catch {
      return false;
    }
  }

  document.addEventListener(
    'click',
    (event) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
      }
      const anchor = event.target?.closest?.('a[href]');
      if (!anchor) return;

      const rawHref = anchor.getAttribute('href');
      if (!rawHref || rawHref.startsWith('#')) return;

      let targetUrl;
      try {
        targetUrl = new URL(rawHref, window.location.href).toString();
      } catch {
        return;
      }
      if (!isHttpLink(targetUrl)) return;

      // Skip ThreatFusion local UI/API
      try {
        const parsed = new URL(targetUrl);
        if ((parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') && (parsed.port === '5000' || parsed.port === '5173')) {
          return;
        }
      } catch {
        return;
      }

      event.preventDefault();
      event.stopPropagation();

      chrome.runtime.sendMessage(
        { type: 'TF_SCAN_URL', url: targetUrl, includeExplanation: true, actionType: 'link_click' },
        (resp) => {
          if (chrome.runtime.lastError || !resp?.ok) {
            // Backend unavailable: do not claim safe, allow user navigation
            window.location.assign(targetUrl);
            return;
          }
          const data = resp.data || {};
          if (data.isThreat && data.warningUrl) {
            window.location.assign(data.warningUrl);
          } else if (anchor.target === '_blank') {
            window.open(targetUrl, '_blank', 'noopener,noreferrer');
          } else {
            window.location.assign(targetUrl);
          }
        }
      );
    },
    true
  );
})();
