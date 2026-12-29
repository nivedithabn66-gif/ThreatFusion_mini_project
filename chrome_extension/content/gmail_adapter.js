/**
 * Resilient Gmail DOM adapter for pre-open inbox interception, Stage B full-body extraction,
 * and supported Gmail UI Move-to-Spam action (never permanently deletes emails).
 */
(() => {
  const URL_RE = /https?:\/\/[^\s"'<>()]+/gi;

  function extractUrlsFromText(text) {
    const matches = String(text || '').match(URL_RE) || [];
    return [...new Set(matches.map((u) => u.replace(/[.,;!?)]+$/, '')))];
  }

  function hashString(str) {
    let h = 0;
    for (let i = 0; i < str.length; i += 1) {
      h = (h * 31 + str.charCodeAt(i)) >>> 0;
    }
    return h.toString(16);
  }

  window.ThreatFusionEmailAdapter = {
    provider: 'gmail',

    isSupportedPage() {
      return window.location.hostname === 'mail.google.com';
    },

    findInboxRowFromTarget(target) {
      if (!target || typeof target.closest !== 'function') return null;
      return target.closest('tr.zA, div[role="row"].zA, tr[role="row"], [data-tf-email-row]');
    },

    isRowInteractiveControl(target) {
      if (!target || typeof target.closest !== 'function') return false;
      return Boolean(
        target.closest(
          '[role="checkbox"], input[type="checkbox"], [aria-label*="Star"], [aria-label*="Important"], [data-tooltip*="Star"], [data-tooltip*="Select"], .oZ-x3, .apU, .aXw'
        )
      );
    },

    extractInboxRowData(row) {
      if (!row) return null;
      const senderEl =
        row.querySelector('.yW span[email]') ||
        row.querySelector('span[email]') ||
        row.querySelector('.zF') ||
        row.querySelector('.yP');
      const senderEmail = (senderEl?.getAttribute?.('email') || row.getAttribute?.('data-sender-email') || '').trim();
      const senderName = (
        senderEl?.getAttribute?.('name') ||
        senderEl?.textContent ||
        row.getAttribute?.('data-sender-name') ||
        ''
      ).trim();

      const subjectEl =
        row.querySelector('.bog span') ||
        row.querySelector('.bog') ||
        row.querySelector('.y6 span') ||
        row.querySelector('[data-thread-id] span') ||
        row.querySelector('.tf-subject');
      const snippetEl =
        row.querySelector('.y2') ||
        row.querySelector('.Zt') ||
        row.querySelector('.tf-snippet');

      const subject = (subjectEl?.textContent || row.getAttribute?.('data-subject') || '').trim();
      const rawSnippet = (snippetEl?.textContent || row.getAttribute?.('data-snippet') || '').replace(/^\s*[-–—]\s*/, '').trim();

      const linkEls = Array.from(row.querySelectorAll('a[href]'));
      const hrefLinks = linkEls
        .map((a) => a.getAttribute('href'))
        .filter((h) => h && (h.startsWith('http://') || h.startsWith('https://')));
      const textLinks = extractUrlsFromText(`${subject} ${rawSnippet}`);
      const links = [...new Set([...hrefLinks, ...textLinks])];

      const threadId =
        row.getAttribute?.('data-legacy-thread-id') ||
        row.getAttribute?.('data-thread-id') ||
        row.querySelector?.('[data-legacy-thread-id]')?.getAttribute('data-legacy-thread-id') ||
        '';
      const messageKey = threadId || `gmail_${hashString(`${senderEmail}|${subject}|${rawSnippet.slice(0, 80)}`)}`;

      return {
        messageKey,
        sender: { name: senderName, email: senderEmail },
        subject,
        snippet: rawSnippet,
        links,
        row,
      };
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
      if (subjEl && subjEl.offsetParent === null) return null;
      if (!subjEl && bodyEl && bodyEl.offsetParent === null) return null;

      const subject = (subjEl?.textContent || '').trim();
      const body = (bodyEl?.innerText || bodyEl?.textContent || '').trim();
      if (!subject && !body) return null;

      const senderEl =
        document.querySelector('span.gD[email]') ||
        document.querySelector('h3.iw span[email]') ||
        document.querySelector('div[role="main"] span[email]');
      const senderEmail = (senderEl?.getAttribute?.('email') || '').trim();
      const senderName = (senderEl?.getAttribute?.('name') || senderEl?.textContent || '').trim();

      const linkEls = bodyEl ? Array.from(bodyEl.querySelectorAll('a[href]')) : [];
      const hrefLinks = linkEls
        .map((a) => a.getAttribute('href'))
        .filter((h) => h && (h.startsWith('http://') || h.startsWith('https://')));
      const links = [...new Set([...hrefLinks, ...extractUrlsFromText(body)])];

      const threadEl =
        subjEl?.closest?.('[data-legacy-thread-id]') ||
        bodyEl?.closest?.('[data-legacy-thread-id]') ||
        document.querySelector('div[role="main"] [data-legacy-thread-id]') ||
        document.querySelector('[data-legacy-thread-id]');
      const threadId = threadEl?.getAttribute('data-legacy-thread-id') || '';
      const messageKey = threadId || `gmail_${hashString(`${senderEmail}|${subject}`)}`;

      return {
        messageKey,
        sender: { name: senderName, email: senderEmail },
        subject,
        body,
        links,
        linkEls,
        mountTarget: subjEl?.parentElement || bodyEl?.parentElement || null,
      };
    },

    openInboxRow(row, originalTarget = null) {
      if (!row) return false;
      const clickTarget =
        (originalTarget && typeof row.contains === 'function' && row.contains(originalTarget) ? originalTarget : null) ||
        row.querySelector('.bog') ||
        row.querySelector('.y6') ||
        row;
      row.dataset.tfBypassIntercept = '1';
      try {
        if (typeof clickTarget.click === 'function') {
          clickTarget.click();
          return true;
        }
        clickTarget.dispatchEvent(
          new MouseEvent('click', { bubbles: true, cancelable: true, view: window })
        );
        return true;
      } finally {
        setTimeout(() => {
          if (row?.dataset) delete row.dataset.tfBypassIntercept;
        }, 50);
      }
    },

    async moveRowToSpam(row) {
      if (!row) {
        return { ok: false, reason: 'Original inbox row is no longer present.' };
      }

      // Select the row checkbox if available so Gmail's toolbar Report Spam action targets it
      const checkbox =
        row.querySelector('[role="checkbox"]') ||
        row.querySelector('input[type="checkbox"]') ||
        row.querySelector('.oZ-jc');
      if (checkbox) {
        const isChecked =
          checkbox.getAttribute?.('aria-checked') === 'true' || Boolean(checkbox.checked);
        if (!isChecked) {
          checkbox.click();
        }
      }

      const spamBtn =
        document.querySelector('[aria-label="Report spam"]') ||
        document.querySelector('[data-tooltip="Report spam"]') ||
        document.querySelector('div[act="9"][role="button"]') ||
        document.querySelector('button[data-tf-action="report-spam"]');

      if (!spamBtn) {
        return {
          ok: false,
          reason:
            'Gmail "Report spam" toolbar button is not accessible in the current DOM. Please use Gmail\'s Report spam button manually.',
        };
      }

      spamBtn.click();

      // Verify row removal or Gmail confirmation toast
      await new Promise((r) => setTimeout(r, 250));
      const rowStillConnected = row.isConnected && !row.hasAttribute('data-tf-moved-to-spam');
      const toastText = (
        document.querySelector('[role="alert"]')?.textContent ||
        document.querySelector('.bAq')?.textContent ||
        ''
      ).toLowerCase();
      const confirmed =
        !rowStillConnected ||
        toastText.includes('spam') ||
        row.getAttribute('data-tf-moved-to-spam') === 'true';

      return confirmed
        ? { ok: true, reason: 'Email moved to Gmail Spam folder.' }
        : { ok: false, reason: 'Could not verify whether Gmail completed Move to Spam.' };
    },

    async moveRowToTrash(row) {
      if (!row) {
        return { ok: false, reason: 'Original inbox row is no longer present.' };
      }

      const checkbox =
        row.querySelector('[role="checkbox"]') ||
        row.querySelector('input[type="checkbox"]') ||
        row.querySelector('.oZ-jc');
      if (checkbox) {
        const isChecked =
          checkbox.getAttribute?.('aria-checked') === 'true' || Boolean(checkbox.checked);
        if (!isChecked) {
          checkbox.click();
        }
      }

      const trashBtn =
        document.querySelector('[aria-label="Delete"]') ||
        document.querySelector('[data-tooltip="Delete"]') ||
        document.querySelector('div[act="10"][role="button"]') ||
        document.querySelector('button[data-tf-action="move-to-trash"]');

      if (!trashBtn) {
        return {
          ok: false,
          reason:
            'Gmail "Delete" (Move to Trash) toolbar button is not accessible in the current DOM.',
        };
      }

      trashBtn.click();
      await new Promise((r) => setTimeout(r, 250));
      const rowStillConnected = row.isConnected && !row.hasAttribute('data-tf-moved-to-trash');
      const toastText = (
        document.querySelector('[role="alert"]')?.textContent ||
        document.querySelector('.bAq')?.textContent ||
        ''
      ).toLowerCase();
      const confirmed =
        !rowStillConnected ||
        toastText.includes('trash') ||
        toastText.includes('deleted') ||
        row.getAttribute('data-tf-moved-to-trash') === 'true';

      return confirmed
        ? { ok: true, reason: 'Email moved to Gmail Trash.' }
        : { ok: false, reason: 'Could not verify whether Gmail completed Move to Trash.' };
    },

    async moveOpenEmailToTrash() {
      const trashBtn =
        document.querySelector('[aria-label="Delete"]') ||
        document.querySelector('[data-tooltip="Delete"]') ||
        document.querySelector('div[act="10"][role="button"]') ||
        document.querySelector('button[data-tf-action="move-to-trash"]');

      if (!trashBtn) {
        return {
          ok: false,
          reason: 'Gmail "Delete" (Move to Trash) toolbar button is not accessible.',
        };
      }

      trashBtn.click();
      await new Promise((r) => setTimeout(r, 300));
      const toastText = (
        document.querySelector('[role="alert"]')?.textContent ||
        document.querySelector('.bAq')?.textContent ||
        ''
      ).toLowerCase();
      return {
        ok: true,
        reason: toastText.includes('trash') || toastText.includes('deleted')
          ? 'Email moved to Gmail Trash.'
          : 'Delete action triggered in Gmail.',
      };
    },
  };
})();
