/**
 * Resilient Gmail DOM adapter (structured for future Outlook Web adapter parity).
 */
(() => {
  window.ThreatFusionEmailAdapter = {
    provider: 'gmail',

    isSupportedPage() {
      return window.location.hostname === 'mail.google.com';
    },

    getSubjectElement() {
      return (
        document.querySelector('h2.hP') ||
        document.querySelector('[data-legacy-thread-id] h2') ||
        document.querySelector('div[role="main"] h2')
      );
    },

    getBodyElement() {
      return (
        document.querySelector('div.a3s.aiL') ||
        document.querySelector('div.a3s') ||
        document.querySelector('div[role="listitem"] div[dir="ltr"]')
      );
    },

    extractOpenEmail() {
      const subjEl = this.getSubjectElement();
      const bodyEl = this.getBodyElement();
      if (!subjEl && !bodyEl) return null;

      const subject = (subjEl?.textContent || '').trim();
      const body = (bodyEl?.innerText || bodyEl?.textContent || '').trim();
      if (!subject && !body) return null;

      const linkEls = bodyEl ? Array.from(bodyEl.querySelectorAll('a[href]')) : [];
      const links = linkEls
        .map((a) => a.getAttribute('href'))
        .filter((h) => h && (h.startsWith('http://') || h.startsWith('https://')));

      return {
        subject,
        body,
        links: [...new Set(links)],
        linkEls,
        mountTarget: subjEl?.parentElement || bodyEl?.parentElement || null,
      };
    },
  };
})();
