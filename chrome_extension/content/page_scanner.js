/**
 * Page-level URL scanner for current tab URL on load/idle.
 */
(() => {
  if (window.__tfPageScannerLoaded) return;
  window.__tfPageScannerLoaded = true;

  const url = window.location.href;
  if (!url.startsWith('http://') && !url.startsWith('https://')) return;

  try {
    chrome.runtime.sendMessage({
      type: 'TF_SCAN_URL',
      url,
      includeExplanation: true,
      actionType: 'page_load',
    });
  } catch {
    // Extension context invalidated
  }
})();
