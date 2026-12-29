/**
 * Pre-Open Email Interception & Stage B Deep Scanner for Gmail.
 *
 * Stage A (Before Opening):
 *   Intercepts inbox row clicks and Enter/o keyboard opens, pauses navigation,
 *   displays the live scanning overlay (THREATFUSION AI / SCANNING EMAIL...),
 *   scans sender/subject/preview/links, and:
 *   - SAFE (LEGITIMATE): shows green verified indicator and auto-opens the email.
 *   - MALICIOUS / PHISHING: blocks auto-open and shows warning modal with
 *     OPEN ANYWAY, MOVE TO SPAM (2-step confirmation), and CANCEL.
 *   - UNVERIFIED: shows amber warning ("THREATFUSION AI COULD NOT FULLY VERIFY THIS EMAIL.").
 *   - SCAN_UNAVAILABLE: shows unavailable warning (never labeled SAFE).
 *
 * Stage B (After Opening):
 *   When full body loads, performs deep scan (when consent is enabled). If deep scan
 *   flags phishing/malicious links, shows [WARNING VIEW] banner and guards flagged links
 *   with #tf-link-warning-modal.
 */
(() => {
  if (window.__tfEmailScannerLoaded) return;
  window.__tfEmailScannerLoaded = true;

  const STAGES = [
    'Identifying sender',
    'Extracting email keywords',
    'Analysing subject and preview',
    'Checking suspicious links',
    'Analysing phishing indicators',
    'Generating security classification',
  ];

  let cachedSettings = {
    protectionEnabled: true,
    urlScanningEnabled: true,
    emailScanningConsent: false,
    autoInboxScanEnabled: true,
    preOpenProtectionEnabled: true,
    suspiciousEmailWarningsEnabled: true,
  };

  let lastOpenSignature = '';
  let stage2ArmedKey = null;
  const rowResultsByKey = new Map();
  const rowSigByKey = new Map();
  const inFlightRowPromises = new Map();
  const previewApprovedKeys = new Set();
  let debounceTimer = null;
  let inFlightScanKey = null;
  let stageTimer = null;

  function ensureStyles() {
    if (document.getElementById('tf-preopen-styles')) return;
    const style = document.createElement('style');
    style.id = 'tf-preopen-styles';
    style.setAttribute('id', 'tf-preopen-styles');
    style.textContent = `
      @keyframes tf-spin { to { transform: rotate(360deg); } }
      @keyframes tf-scanline-sweep {
        0% { top: 4%; opacity: 0.25; }
        50% { top: 94%; opacity: 0.9; }
        100% { top: 4%; opacity: 0.25; }
      }
      #tf-stage1-overlay {
        position: fixed; inset: 0; z-index: 2147483645;
        pointer-events: none;
        background: rgba(2, 6, 23, 0.22); backdrop-filter: blur(2px);
        overflow: hidden;
        font-family: Inter, system-ui, -apple-system, sans-serif;
      }
      .tf-stage1-pill {
        position: fixed; top: 18px; left: 50%; transform: translateX(-50%);
        display: inline-flex; align-items: center; gap: 10px;
        padding: 9px 18px; border-radius: 999px;
        background: rgba(15, 23, 42, 0.88); border: 1px solid rgba(56, 189, 248, 0.5);
        color: #f8fafc; font-size: 12px; font-weight: 700; letter-spacing: 0.04em;
        box-shadow: 0 12px 32px rgba(2, 6, 23, 0.45);
      }
      #tf-preopen-overlay, #tf-preopen-warning-modal, #tf-link-warning-modal {
        position: fixed; inset: 0; z-index: 2147483646;
        background: #fef2f2;
        display: flex; align-items: center; justify-content: center; padding: 20px;
        font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        overflow: hidden;
      }
      #tf-stage2-overlay {
        position: fixed; inset: 0; z-index: 2147483647;
        background: #fef2f2;
        display: flex; align-items: center; justify-content: center; padding: 20px;
        font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        overflow: hidden;
      }
      .tf-stage2-card {
        position: relative; overflow: hidden;
        width: 100%; max-width: 560px; border-radius: 16px; padding: 28px;
        background: #ffffff; color: #0f172a; border: 2px solid rgba(220, 38, 38, 0.25);
        box-shadow: 0 20px 50px rgba(0, 0, 0, 0.14);
      }
      .tf-stage2-card .tf-brand {
        color: #dc2626;
      }
      .tf-stage2-card .tf-meta-box {
        background: #f8fafc; border: 1px solid rgba(220, 38, 38, 0.25); color: #0f172a;
      }
      .tf-stage2-card .tf-btn-ghost {
        background: #f8fafc; border: 1px solid rgba(220, 38, 38, 0.25); color: #0f172a;
      }
      .tf-stage2-scanwrap {
        position: relative; height: 56px; margin: 14px 0; border-radius: 10px;
        background: #f8fafc; border: 1px solid rgba(220, 38, 38, 0.25); overflow: hidden;
        display: flex; align-items: center; justify-content: center;
      }
      .tf-stage2-scanline {
        position: absolute; left: 0; right: 0; height: 3px;
        background: linear-gradient(90deg, transparent 0%, #dc2626 50%, transparent 100%);
        box-shadow: 0 0 14px 3px rgba(220, 38, 38, 0.45);
        animation: tf-scanline-sweep 1.6s ease-in-out infinite;
      }
      .tf-pill-ad { background: #ede9fe; color: #5b21b6; }
      .tf-scan-beams {
        position: fixed; inset: 0; pointer-events: none; z-index: 0; overflow: hidden;
      }
      .tf-scan-line {
        position: absolute; left: 0; right: 0; height: 2px;
        background: linear-gradient(90deg, transparent 0%, rgba(56, 189, 248, 0.85) 20%, rgba(34, 211, 238, 0.95) 50%, rgba(56, 189, 248, 0.85) 80%, transparent 100%);
        box-shadow: 0 0 18px 4px rgba(56, 189, 248, 0.45);
        animation: tf-scanline-sweep 2.2s ease-in-out infinite;
      }
      .tf-scan-line.beam-2 { animation-delay: -0.75s; opacity: 0.55; height: 1.5px; }
      .tf-scan-line.beam-3 { animation-delay: -1.45s; opacity: 0.35; height: 1px; }
      .tf-modal {
        position: relative; z-index: 1;
        width: 100%; max-width: 560px; border-radius: 16px; padding: 28px;
        background: #ffffff; color: #0f172a; border: 2px solid rgba(220, 38, 38, 0.25);
        box-shadow: 0 20px 50px rgba(0, 0, 0, 0.14);
      }
      .tf-modal .tf-brand { color: #dc2626; }
      .tf-modal .tf-meta-box {
        background: #f8fafc; border: 1px solid rgba(220, 38, 38, 0.25); color: #0f172a;
      }
      .tf-modal .tf-btn-ghost {
        background: #f8fafc; border: 1px solid rgba(220, 38, 38, 0.25); color: #0f172a;
      }
      .tf-modal-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px; }
      .tf-brand { font-size: 13px; font-weight: 800; letter-spacing: 0.08em; color: #2563eb; }
      .tf-status-pill { padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }
      .tf-pill-scan { background: #dbeafe; color: #1d4ed8; }
      .tf-pill-safe { background: #dcfce7; color: #166534; }
      .tf-pill-danger { background: #fee2e2; color: #991b1b; }
      .tf-pill-warn { background: #fef3c7; color: #92400e; }
      .tf-spinner {
        width: 18px; height: 18px; border: 2.5px solid #93c5fd; border-top-color: #2563eb;
        border-radius: 50%; animation: tf-spin 0.8s linear infinite; display: inline-block;
      }
      .tf-meta-box {
        background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px;
        padding: 12px; margin: 12px 0; font-size: 13px; display: flex; flex-direction: column; gap: 5px;
      }
      .tf-btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 16px; }
      .tf-btn {
        border: none; border-radius: 8px; padding: 9px 14px; font-size: 13px; font-weight: 600;
        cursor: pointer; transition: opacity 0.15s;
      }
      .tf-btn:hover { opacity: 0.9; }
      .tf-btn-danger { background: #dc2626; color: #ffffff; }
      .tf-btn-warn { background: #d97706; color: #ffffff; }
      .tf-btn-ghost { background: #e2e8f0; color: #0f172a; }
      .tf-btn-primary { background: #2563eb; color: #ffffff; }
      .tf-inbox-badge {
        display: inline-block; margin-left: 6px; padding: 2px 6px; border-radius: 6px;
        font-size: 10px; font-weight: 700; letter-spacing: 0.03em;
      }
    `;
    document.head?.appendChild(style);
  }

  function removeModalById(id) {
    const el = document.getElementById(id);
    if (el) el.remove();
  }

  function removeOverlay() {
    if (stageTimer) {
      clearInterval(stageTimer);
      stageTimer = null;
    }
    removeModalById('tf-preopen-overlay');
    removeModalById('tf-preopen-warning-modal');
  }

  function sendRuntimeMessage(msg) {
    return new Promise((resolve) => {
      try {
        if (!chrome?.runtime?.id) {
          resolve({
            ok: false,
            error: 'Extension was reloaded. Please refresh this Gmail tab (F5) to reconnect ThreatFusion AI.',
          });
          return;
        }
        chrome.runtime.sendMessage(msg, (resp) => {
          if (chrome.runtime.lastError) {
            const errMsg = chrome.runtime.lastError.message || 'Extension IPC error';
            resolve({
              ok: false,
              error: errMsg.includes('context invalidated')
                ? 'Extension was reloaded. Please refresh this Gmail tab (F5) to reconnect ThreatFusion AI.'
                : errMsg,
            });
            return;
          }
          resolve(resp || { ok: false, error: 'Empty response' });
        });
      } catch (err) {
        const errMsg = err?.message || 'Extension IPC error';
        resolve({
          ok: false,
          error: errMsg.includes('context invalidated')
            ? 'Extension was reloaded. Please refresh this Gmail tab (F5) to reconnect ThreatFusion AI.'
            : errMsg,
        });
      }
    });
  }

  async function refreshSettings() {
    const resp = await sendRuntimeMessage({ type: 'TF_GET_EMAIL_SETTINGS' });
    if (resp?.ok && resp.data) {
      cachedSettings = { ...cachedSettings, ...resp.data };
    }
    return cachedSettings;
  }

  function setRowBadge(row, classification) {
    if (!row) return;
    let badge = row.querySelector('.tf-inbox-badge');
    if (!badge) {
      badge = document.createElement('span');
      badge.className = 'tf-inbox-badge';
      const anchor = row.querySelector('.bog') || row;
      anchor.appendChild(badge);
    }
    badge.setAttribute('data-tf-classification', classification);
    badge.textContent = classification;
    if (classification === 'SAFE') {
      badge.style.background = '#dcfce7';
      badge.style.color = '#166534';
    } else if (classification === 'SCANNING' || classification === 'QUEUED') {
      badge.style.background = '#dbeafe';
      badge.style.color = '#1d4ed8';
    } else if (classification === 'MALICIOUS') {
      badge.style.background = '#fee2e2';
      badge.style.color = '#991b1b';
    } else if (classification === 'SUSPICIOUS') {
      badge.style.background = '#ffedd5';
      badge.style.color = '#9a3412';
    } else {
      badge.style.background = '#fef3c7';
      badge.style.color = '#92400e';
    }
  }

  function showScanningOverlay(extracted) {
    ensureStyles();
    removeOverlay();

    const overlay = document.createElement('div');
    overlay.id = 'tf-preopen-overlay';
    overlay.setAttribute('id', 'tf-preopen-overlay');
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');

    const modal = document.createElement('div');
    modal.className = 'tf-modal';

    const head = document.createElement('div');
    head.className = 'tf-modal-head';
    const brand = document.createElement('span');
    brand.className = 'tf-brand';
    brand.textContent = 'THREATFUSION AI';
    const pill = document.createElement('span');
    pill.className = 'tf-status-pill tf-pill-scan';
    pill.textContent = 'SCANNING EMAIL...';
    head.appendChild(brand);
    head.appendChild(pill);

    const statusLine = document.createElement('div');
    statusLine.style.cssText = 'display:flex;align-items:center;gap:10px;font-weight:700;font-size:15px;';
    const spinner = document.createElement('span');
    spinner.className = 'tf-spinner';
    const statusText = document.createElement('span');
    statusText.textContent = 'Inspecting email before opening...';
    statusLine.appendChild(spinner);
    statusLine.appendChild(statusText);

    const meta = document.createElement('div');
    meta.className = 'tf-meta-box';
    const senderLine = document.createElement('div');
    senderLine.textContent = `Sender: ${extracted.sender?.name || ''} ${extracted.sender?.email ? `<${extracted.sender.email}>` : ''}`.trim() || 'Sender: Unknown';
    const subjLine = document.createElement('div');
    subjLine.textContent = `Subject: ${extracted.subject || '(No Subject)'}`;
    meta.appendChild(senderLine);
    meta.appendChild(subjLine);

    const beams = document.createElement('div');
    beams.className = 'tf-scan-beams';
    const line1 = document.createElement('div');
    line1.className = 'tf-scan-line beam-1';
    const line2 = document.createElement('div');
    line2.className = 'tf-scan-line beam-2';
    const line3 = document.createElement('div');
    line3.className = 'tf-scan-line beam-3';
    beams.appendChild(line1);
    beams.appendChild(line2);
    beams.appendChild(line3);

    const scanNote = document.createElement('div');
    scanNote.style.cssText = 'font-size:12px;opacity:0.8;margin-top:4px;';
    scanNote.textContent = 'Running sender, keyword, URL, and ML verification before opening...';

    modal.appendChild(head);
    modal.appendChild(statusLine);
    modal.appendChild(meta);
    modal.appendChild(scanNote);
    overlay.appendChild(beams);
    overlay.appendChild(modal);
    document.body.appendChild(overlay);
    return overlay;
  }

  function showDecisionModal({ extracted, result, row, originalTarget }) {
    ensureStyles();
    removeOverlay();

    const cls = String(result?.classification || 'SCAN_UNAVAILABLE').toUpperCase();
    const emailCls = String(result?.emailClassification || '').toUpperCase();
    const emailCat = String(result?.emailCategory || cls).toUpperCase();
    const isSafe = cls === 'SAFE' && emailCat !== 'SPAM';
    const isPhishing = cls === 'MALICIOUS' || emailCls === 'PHISHING' || emailCat === 'FRAUDULENT';
    const isSuspicious = !isPhishing && (cls === 'SUSPICIOUS' || emailCat === 'MISLEADING' || emailCat === 'SPAM');
    const isConsentRequired = emailCls === 'CONSENT_REQUIRED' && !isPhishing;
    const isUnavailable = cls === 'SCAN_UNAVAILABLE';

    if (isSafe) {
      const safeOverlay = document.createElement('div');
      safeOverlay.id = 'tf-preopen-overlay';
      safeOverlay.setAttribute('id', 'tf-preopen-overlay');
      const modal = document.createElement('div');
      modal.className = 'tf-modal';
      const msg = document.createElement('div');
      msg.style.cssText = 'font-weight:700;color:#16a34a;font-size:15px;';
      msg.textContent = 'EMAIL VERIFIED – NO SIGNIFICANT THREATS DETECTED';
      modal.appendChild(msg);
      safeOverlay.appendChild(modal);
      document.body.appendChild(safeOverlay);
      return;
    }

    const overlay = document.createElement('div');
    overlay.id = 'tf-preopen-warning-modal';
    overlay.setAttribute('id', 'tf-preopen-warning-modal');
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');

    const modal = document.createElement('div');
    modal.className = 'tf-modal';

    const head = document.createElement('div');
    head.className = 'tf-modal-head';
    const brand = document.createElement('span');
    brand.className = 'tf-brand';
    brand.textContent = 'THREATFUSION AI';

    const pill = document.createElement('span');
    pill.className = `tf-status-pill ${isPhishing ? 'tf-pill-danger' : 'tf-pill-warn'}`;
    pill.textContent = isPhishing
      ? `${emailCat} / MALICIOUS`
      : isSuspicious
      ? `${emailCat} WARNING`
      : isConsentRequired
      ? 'CONSENT REQUIRED'
      : isUnavailable
      ? 'SCAN UNAVAILABLE'
      : 'UNVERIFIED';
    head.appendChild(brand);
    head.appendChild(pill);

    const headline = document.createElement('div');
    headline.style.cssText = 'font-size:16px;font-weight:700;margin-bottom:8px;';
    if (isPhishing) {
      headline.style.color = '#dc2626';
      headline.textContent = 'THREATFUSION AI WARNING: THREAT DETECTED – THIS EMAIL MAY BE UNSAFE';
    } else if (isSuspicious) {
      headline.style.color = '#ea580c';
      headline.textContent = 'CAUTION – THIS EMAIL REQUIRES YOUR ATTENTION';
    } else if (isConsentRequired) {
      headline.style.color = '#2563eb';
      headline.textContent = 'CONSENT REQUIRED: Enable Email Content Scanning';
    } else if (isUnavailable) {
      headline.style.color = '#d97706';
      headline.textContent = 'EMAIL SCAN UNAVAILABLE – VERIFICATION COULD NOT BE COMPLETED. (SCAN UNAVAILABLE)';
    } else {
      headline.style.color = '#d97706';
      headline.textContent = 'EMAIL COULD NOT BE FULLY VERIFIED (UNVERIFIED)';
    }

    const scopeNote = document.createElement('div');
    scopeNote.style.cssText = 'font-size:12px;opacity:0.85;margin-bottom:8px;';
    scopeNote.textContent =
      'Pre-open Stage A check only: full email body has not been loaded yet.';

    const meta = document.createElement('div');
    meta.className = 'tf-meta-box';
    const sLine = document.createElement('div');
    sLine.textContent = `Sender: ${result?.senderDisplay || extracted.sender?.email || 'Unknown'}`;
    const subjLine = document.createElement('div');
    subjLine.textContent = `Subject: ${extracted.subject || '(No Subject)'}`;
    meta.appendChild(sLine);
    meta.appendChild(subjLine);

    if (result?.risk_score != null) {
      const rLine = document.createElement('div');
      rLine.textContent = `Risk Score: ${Number(result.risk_score).toFixed(1)}/100`;
      meta.appendChild(rLine);
    }

    const reasons = Array.isArray(result?.reasons) ? result.reasons : [];
    const linkUrls = (result?.suspiciousLinks || []).map((l) => l.url).filter(Boolean);
    const reasonText = [...reasons, ...linkUrls].slice(0, 4).join(' | ');
    if (reasonText) {
      const reasonEl = document.createElement('div');
      reasonEl.textContent = `Reasons: ${reasonText}`;
      meta.appendChild(reasonEl);
    }

    const btnRow = document.createElement('div');
    btnRow.className = 'tf-btn-row';

    if (isConsentRequired) {
      const enableBtn = document.createElement('button');
      enableBtn.id = 'tf-btn-enable-consent';
      enableBtn.setAttribute('id', 'tf-btn-enable-consent');
      enableBtn.className = 'tf-btn tf-btn-primary';
      enableBtn.textContent = 'Enable Email Scanning';
      enableBtn.addEventListener('click', async () => {
        enableBtn.disabled = true;
        enableBtn.textContent = 'Enabling & Scanning...';
        await sendRuntimeMessage({ type: 'TF_ENABLE_EMAIL_CONSENT' });
        cachedSettings.emailScanningConsent = true;
        rowResultsByKey.delete(extracted.messageKey);
        removeOverlay();
        await handlePreOpenRow(row, originalTarget);
      });
      btnRow.appendChild(enableBtn);
    }

    const openBtn = document.createElement('button');
    openBtn.id = 'tf-btn-view-spam';
    openBtn.setAttribute('id', 'tf-btn-view-spam');
    openBtn.className = isPhishing ? 'tf-btn tf-btn-danger' : 'tf-btn tf-btn-warn';
    openBtn.setAttribute('data-tf-btn', 'open-anyway');
    openBtn.textContent = isPhishing ? 'OPEN ANYWAY' : 'Open Anyway';
    openBtn.addEventListener('click', () => {
      previewApprovedKeys.add(extracted.messageKey);
      removeOverlay();
      window.ThreatFusionEmailAdapter.openInboxRow(row, originalTarget);
    });
    btnRow.appendChild(openBtn);

    if (isPhishing || isSuspicious || cls === 'UNVERIFIED') {
      const spamBtn = document.createElement('button');
      spamBtn.id = 'tf-btn-move-spam';
      spamBtn.setAttribute('id', 'tf-btn-move-spam');
      spamBtn.className = 'tf-btn tf-btn-primary';
      spamBtn.setAttribute('data-tf-btn', 'move-to-spam');
      spamBtn.textContent = 'MOVE TO SPAM';
      let confirmArmed = false;
      spamBtn.addEventListener('click', async () => {
        if (!confirmArmed) {
          confirmArmed = true;
          spamBtn.textContent = 'CONFIRM MOVE TO SPAM';
          return;
        }
        spamBtn.disabled = true;
        spamBtn.textContent = 'Moving...';
        const moveRes = await window.ThreatFusionEmailAdapter.moveRowToSpam(row);
        if (moveRes.ok) {
          await sendRuntimeMessage({
            type: 'TF_EMAIL_MOVED_TO_SPAM',
            meta: {
              messageKey: extracted.messageKey,
              sender: extracted.sender?.email || extracted.sender?.name || 'unknown',
              subject: extracted.subject || '(No Subject)',
              classification: emailCat,
              risk_score: result?.risk_score ?? 0,
              indicators: reasons,
            },
          });
          removeOverlay();
        } else {
          spamBtn.disabled = false;
          confirmArmed = false;
          spamBtn.textContent = 'MOVE TO SPAM';
          const errNote = document.createElement('div');
          errNote.style.cssText = 'color:#dc2626;font-size:12px;margin-top:8px;';
          errNote.textContent = moveRes.reason;
          modal.appendChild(errNote);
        }
      });
      btnRow.appendChild(spamBtn);

      if (isPhishing || isSuspicious) {
        const trashBtn = document.createElement('button');
        trashBtn.id = 'tf-btn-move-trash';
        trashBtn.setAttribute('id', 'tf-btn-move-trash');
        trashBtn.className = 'tf-btn tf-btn-ghost';
        trashBtn.setAttribute('data-tf-btn', 'move-to-trash');
        trashBtn.textContent = 'MOVE TO TRASH';
        let trashArmed = false;
        trashBtn.addEventListener('click', async () => {
          if (!trashArmed) {
            trashArmed = true;
            trashBtn.textContent = 'CONFIRM MOVE TO TRASH';
            return;
          }
          trashBtn.disabled = true;
          trashBtn.textContent = 'Moving...';
          const moveRes = await window.ThreatFusionEmailAdapter.moveRowToTrash(row);
          if (moveRes.ok) {
            await sendRuntimeMessage({
              type: 'TF_EMAIL_MOVED_TO_TRASH',
              meta: {
                messageKey: extracted.messageKey,
                sender: extracted.sender?.email || extracted.sender?.name || 'unknown',
                subject: extracted.subject || '(No Subject)',
                classification: emailCat,
                risk_score: result?.risk_score ?? 0,
                indicators: reasons,
              },
            });
            removeOverlay();
          } else {
            trashBtn.disabled = false;
            trashArmed = false;
            trashBtn.textContent = 'MOVE TO TRASH';
            const errNote = document.createElement('div');
            errNote.style.cssText = 'color:#dc2626;font-size:12px;margin-top:8px;';
            errNote.textContent = moveRes.reason;
            modal.appendChild(errNote);
          }
        });
        btnRow.appendChild(trashBtn);
      }
    }

    const rescanBtn = document.createElement('button');
    rescanBtn.id = 'tf-btn-rescan';
    rescanBtn.setAttribute('id', 'tf-btn-rescan');
    rescanBtn.className = 'tf-btn tf-btn-ghost';
    rescanBtn.setAttribute('data-tf-btn', 'rescan');
    rescanBtn.textContent = 'Rescan Email';
    rescanBtn.addEventListener('click', () => {
      removeOverlay();
      handlePreOpenRow(row, originalTarget, { forceRescan: true });
    });
    btnRow.appendChild(rescanBtn);

    const cancelBtn = document.createElement('button');
    cancelBtn.id = 'tf-btn-cancel';
    cancelBtn.setAttribute('id', 'tf-btn-cancel');
    cancelBtn.className = 'tf-btn tf-btn-ghost';
    cancelBtn.setAttribute('data-tf-btn', 'cancel');
    cancelBtn.textContent = isPhishing ? 'CANCEL' : 'Return to Inbox';
    cancelBtn.addEventListener('click', () => {
      removeOverlay();
    });
    btnRow.appendChild(cancelBtn);

    modal.appendChild(head);
    modal.appendChild(headline);
    modal.appendChild(scopeNote);
    modal.appendChild(meta);
    modal.appendChild(btnRow);
    overlay.appendChild(modal);
    document.body.appendChild(overlay);
  }

  async function scanInboxRow(row, { forceRescan = false } = {}) {
    const adapter = window.ThreatFusionEmailAdapter;
    if (!adapter || !adapter.isSupportedPage() || !row) return null;

    const extracted = adapter.extractInboxRowData(row);
    if (!extracted) return null;

    if (!cachedSettings.protectionEnabled || !cachedSettings.autoInboxScanEnabled) {
      return null;
    }

    if (!cachedSettings.emailScanningConsent && extracted.links.length === 0) {
      setRowBadge(row, 'CONSENT_DISABLED');
      const consentRes = {
        classification: 'UNVERIFIED',
        emailClassification: 'CONSENT_REQUIRED',
        emailScanningConsent: false,
        senderDisplay: extracted.sender?.email || extracted.sender?.name || 'Unknown',
        reasons: ['Email content scanning consent is disabled.'],
      };
      rowResultsByKey.set(extracted.messageKey, consentRes);
      return consentRes;
    }

    const sig = `${extracted.subject}|${extracted.snippet}|${extracted.links.join(',')}|${cachedSettings.emailScanningConsent}`;
    const cachedRow = rowResultsByKey.get(extracted.messageKey);
    if (
      !forceRescan &&
      rowSigByKey.get(extracted.messageKey) === sig &&
      cachedRow &&
      cachedRow.classification !== 'SCAN_UNAVAILABLE'
    ) {
      return cachedRow;
    }
    if (!forceRescan && inFlightRowPromises.has(extracted.messageKey)) {
      return inFlightRowPromises.get(extracted.messageKey);
    }

    const scanPromise = (async () => {
      setRowBadge(row, 'SCANNING');
      let result;
      try {
        const resp = await sendRuntimeMessage({
          type: 'TF_SCAN_EMAIL',
          messageKey: extracted.messageKey,
          sender: extracted.sender,
          subject: extracted.subject,
          snippet: extracted.snippet,
          links: extracted.links,
          scanScope: 'inbox_preview',
          forceRescan,
        });

        result = resp?.ok
          ? resp.data
          : {
              classification: 'SCAN_UNAVAILABLE',
              senderDisplay: extracted.sender?.email || extracted.sender?.name || 'Unknown',
              reasons: [resp?.error || 'Backend unreachable or timed out.'],
            };
      } finally {
        inFlightRowPromises.delete(extracted.messageKey);
      }

      if (!cachedSettings.emailScanningConsent && result.classification !== 'MALICIOUS') {
        setRowBadge(row, 'CONSENT_DISABLED');
      } else {
        setRowBadge(row, result.classification);
      }

      if (result.classification !== 'SCAN_UNAVAILABLE') {
        rowSigByKey.set(extracted.messageKey, sig);
      } else {
        rowSigByKey.delete(extracted.messageKey);
      }
      rowResultsByKey.set(extracted.messageKey, result);
      return result;
    })();

    inFlightRowPromises.set(extracted.messageKey, scanPromise);
    return scanPromise;
  }

  function showStage1InboxOverlay() {
    ensureStyles();
    removeModalById('tf-stage1-overlay');
    if (!document.body) return;

    const overlay = document.createElement('div');
    overlay.id = 'tf-stage1-overlay';
    overlay.setAttribute('id', 'tf-stage1-overlay');

    const beams = document.createElement('div');
    beams.className = 'tf-scan-beams';
    for (const cls of ['beam-1', 'beam-2', 'beam-3']) {
      const line = document.createElement('div');
      line.className = `tf-scan-line ${cls}`;
      beams.appendChild(line);
    }

    const pill = document.createElement('div');
    pill.className = 'tf-stage1-pill';
    const spinner = document.createElement('span');
    spinner.className = 'tf-spinner';
    const label = document.createElement('span');
    label.textContent = 'THREATFUSION AI • STAGE 1: SCANNING INBOX...';
    pill.appendChild(spinner);
    pill.appendChild(label);

    overlay.appendChild(beams);
    overlay.appendChild(pill);
    document.body.appendChild(overlay);
  }

  function removeStage1InboxOverlay() {
    removeModalById('tf-stage1-overlay');
  }

  let inboxQueueRunning = false;
  let inboxRescanPending = false;
  async function scanVisibleInboxRows({ forceRescan = false, showOverlay = false } = {}) {
    const adapter = window.ThreatFusionEmailAdapter;
    if (!adapter || !adapter.isSupportedPage()) return;
    if (inboxQueueRunning && !forceRescan) {
      inboxRescanPending = true;
      return;
    }

    const rows = Array.from(
      document.querySelectorAll('tr.zA, div[role="row"].zA, tr[role="row"], [data-tf-email-row]')
    );
    if (rows.length === 0) return;

    const shouldShowStage1 = Boolean(
      showOverlay &&
        cachedSettings.protectionEnabled &&
        cachedSettings.autoInboxScanEnabled &&
        !adapter.extractOpenEmail()
    );
    const startedAt = Date.now();
    if (shouldShowStage1) {
      showStage1InboxOverlay();
    }

    inboxQueueRunning = true;
    inboxRescanPending = false;
    let idx = 0;
    const workerCount = Math.min(2, rows.length);
    async function worker() {
      while (idx < rows.length) {
        const row = rows[idx++];
        await scanInboxRow(row, { forceRescan });
      }
    }
    try {
      await Promise.all(Array.from({ length: workerCount }, () => worker()));
      if (shouldShowStage1) {
        const elapsed = Date.now() - startedAt;
        if (elapsed < 900) {
          await new Promise((r) => setTimeout(r, 900 - elapsed));
        }
      }
    } finally {
      inboxQueueRunning = false;
      if (shouldShowStage1) {
        removeStage1InboxOverlay();
      }
      if (inboxRescanPending) {
        inboxRescanPending = false;
        scanVisibleInboxRows({ forceRescan: false });
      }
    }
  }

  async function handlePreOpenRow(row, originalTarget = null, { forceRescan = false } = {}) {
    const adapter = window.ThreatFusionEmailAdapter;
    if (!adapter || !adapter.isSupportedPage() || !row) return;

    const extracted = adapter.extractInboxRowData(row);
    if (!extracted) {
      adapter.openInboxRow(row, originalTarget);
      return;
    }

    if (forceRescan) {
      rowResultsByKey.delete(extracted.messageKey);
      rowSigByKey.delete(extracted.messageKey);
    }

    // If already scanned and decision is ready, act immediately without duplicate backend call
    const existing = rowResultsByKey.get(extracted.messageKey);
    if (!forceRescan && existing) {
      if (existing.classification === 'SAFE') {
        adapter.openInboxRow(row, originalTarget);
        return;
      }
      showDecisionModal({ extracted, result: existing, row, originalTarget });
      return;
    }

    if (inFlightScanKey === extracted.messageKey || document.getElementById('tf-preopen-overlay')) {
      return;
    }

    inFlightScanKey = extracted.messageKey;
    showScanningOverlay(extracted);

    try {
      const result = (await scanInboxRow(row, { forceRescan })) || {
        classification: 'SCAN_UNAVAILABLE',
        senderDisplay: extracted.sender?.email || 'Unknown',
        reasons: ['Scan unavailable.'],
      };

      if (result.status === 'DISABLED') {
        removeOverlay();
        adapter.openInboxRow(row, originalTarget);
        return;
      }

      showDecisionModal({ extracted, result, row, originalTarget });

      if (result.classification === 'SAFE') {
        setTimeout(() => {
          removeOverlay();
          adapter.openInboxRow(row, originalTarget);
        }, 50);
      }
    } finally {
      inFlightScanKey = null;
    }
  }

  function renderBanner(mountTarget, data, escalatedFromPreOpen = false) {
    if (!mountTarget) return;
    const existing = document.getElementById('tf-email-protection-banner');
    if (existing) existing.remove();

    const banner = document.createElement('div');
    banner.id = 'tf-email-protection-banner';
    banner.setAttribute('id', 'tf-email-protection-banner');
    banner.style.cssText =
      'margin:10px 0;padding:12px 16px;border-radius:10px;font-family:Inter,system-ui,sans-serif;font-size:13px;line-height:1.45;border:1px solid;display:flex;flex-direction:column;gap:6px;';

    const cls = String(data?.classification || 'UNVERIFIED').toUpperCase();
    const isPhishing = cls === 'MALICIOUS' || String(data?.emailClassification || '').toUpperCase() === 'PHISHING';
    const isAdvertisement = Boolean(
      data?.isAdvertisement || String(data?.emailCategory || '').toUpperCase() === 'ADVERTISEMENT'
    );
    const isSafe = cls === 'SAFE' && !isAdvertisement;

    if (!data?.emailScanningConsent && !isPhishing) {
      banner.style.background = '#eff6ff';
      banner.style.borderColor = '#93c5fd';
      banner.style.color = '#1e3a8a';
      const title = document.createElement('strong');
      title.textContent = 'ThreatFusion AI: Email text scanning is disabled (Privacy Opt-In)';
      const desc = document.createElement('span');
      desc.textContent =
        `Enable "Email Content Scanning Consent" in ThreatFusion Extension Settings to analyze full email text. Links checked: ${(data?.linkResults || []).length}.`;
      banner.appendChild(title);
      banner.appendChild(desc);
      mountTarget.prepend(banner);
      return;
    }

    if (isPhishing) {
      banner.style.background = '#fef2f2';
      banner.style.borderColor = '#fca5a5';
      banner.style.color = '#991b1b';
    } else if (isAdvertisement) {
      banner.style.background = '#f5f3ff';
      banner.style.borderColor = '#c4b5fd';
      banner.style.color = '#5b21b6';
    } else if (isSafe) {
      banner.style.background = '#ecfdf5';
      banner.style.borderColor = '#6ee7b7';
      banner.style.color = '#065f46';
    } else {
      banner.style.background = '#fffbeb';
      banner.style.borderColor = '#fcd34d';
      banner.style.color = '#92400e';
    }

    const header = document.createElement('strong');
    const riskTxt = data?.risk_score != null ? ` (Risk ${Number(data.risk_score).toFixed(1)}/100)` : '';
    header.textContent = isPhishing
      ? `[WARNING VIEW] ${escalatedFromPreOpen ? 'Stage B Deep Scan Alert: ' : ''}ThreatFusion AI Warning: Potential Phishing Detected${riskTxt}`
      : isAdvertisement
      ? `ThreatFusion AI: Advertisement / Promotional Email${riskTxt}`
      : isSafe
      ? `ThreatFusion AI: Email Appears Legitimate${riskTxt}`
      : `ThreatFusion AI: Could Not Fully Verify Email${riskTxt}`;
    banner.appendChild(header);

    if (Array.isArray(data?.reasons) && data.reasons.length > 0) {
      const detail = document.createElement('div');
      detail.textContent = `Indicators: ${data.reasons.slice(0, 3).join(' | ')}`;
      banner.appendChild(detail);
    }

    const bannerActions = document.createElement('div');
    bannerActions.style.cssText = 'display:flex;gap:8px;margin-top:4px;';
    const bannerRescanBtn = document.createElement('button');
    bannerRescanBtn.id = 'tf-banner-rescan';
    bannerRescanBtn.setAttribute('id', 'tf-banner-rescan');
    bannerRescanBtn.style.cssText =
      'border:1px solid currentColor;background:transparent;color:inherit;border-radius:6px;padding:4px 10px;font-size:12px;font-weight:600;cursor:pointer;';
    bannerRescanBtn.textContent = 'Rescan Email';
    bannerRescanBtn.addEventListener('click', () => {
      lastOpenSignature = '';
      scanVisibleEmail();
    });
    bannerActions.appendChild(bannerRescanBtn);
    banner.appendChild(bannerActions);

    mountTarget.prepend(banner);
  }

  function showLinkWarningModal(href) {
    ensureStyles();
    removeModalById('tf-link-warning-modal');

    const overlay = document.createElement('div');
    overlay.id = 'tf-link-warning-modal';
    overlay.setAttribute('id', 'tf-link-warning-modal');
    const modal = document.createElement('div');
    modal.className = 'tf-modal';
    const title = document.createElement('div');
    title.style.cssText = 'font-size:15px;font-weight:700;color:#dc2626;margin-bottom:8px;';
    title.textContent = 'THREATFUSION AI: Suspicious External Link Blocked';
    const desc = document.createElement('div');
    desc.style.cssText = 'font-size:13px;word-break:break-all;margin-bottom:12px;';
    desc.textContent = `Target URL: ${href}`;

    const cancelBtn = document.createElement('button');
    cancelBtn.className = 'tf-btn tf-btn-ghost';
    cancelBtn.textContent = 'Close';
    cancelBtn.addEventListener('click', () => removeModalById('tf-link-warning-modal'));
    modal.appendChild(title);
    modal.appendChild(desc);
    modal.appendChild(cancelBtn);
    overlay.appendChild(modal);
    document.body.appendChild(overlay);
  }

  function highlightAndGuardSuspiciousLinks(linkEls, linkResults, lockLinks = false) {
    const badUrls = new Set(
      (linkResults || [])
        .filter((r) => ['MALICIOUS', 'PHISHING', 'GOVERNMENT_RESTRICTED'].includes(String(r.classification || r.prediction).toUpperCase()))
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
        if (lockLinks && !el.dataset.tfLinkGuarded) {
          el.dataset.tfLinkGuarded = '1';
          el.addEventListener('click', (ev) => {
            ev.preventDefault();
            ev.stopPropagation();
            showLinkWarningModal(href);
          });
        }
      }
    }
  }

  function removeStage2Overlay() {
    removeModalById('tf-stage2-overlay');
  }

  function showStage2ScanningOverlay(extracted) {
    ensureStyles();
    removeStage2Overlay();

    const overlay = document.createElement('div');
    overlay.id = 'tf-stage2-overlay';
    overlay.setAttribute('id', 'tf-stage2-overlay');

    const card = document.createElement('div');
    card.className = 'tf-stage2-card';

    const head = document.createElement('div');
    head.className = 'tf-modal-head';
    const brand = document.createElement('span');
    brand.className = 'tf-brand';
    brand.textContent = 'THREATFUSION AI • STAGE 2';
    const pill = document.createElement('span');
    pill.className = 'tf-status-pill tf-pill-scan';
    pill.textContent = 'DEEP SCANNING EMAIL...';
    head.appendChild(brand);
    head.appendChild(pill);

    const scanWrap = document.createElement('div');
    scanWrap.className = 'tf-stage2-scanwrap';
    const scanLine = document.createElement('div');
    scanLine.className = 'tf-stage2-scanline';
    const scanLabel = document.createElement('span');
    scanLabel.style.cssText = 'font-size:12px;font-weight:700;color:#dc2626;letter-spacing:0.04em;z-index:1;';
    scanLabel.textContent = 'ANALYSING FULL EMAIL BODY & LINKS';
    scanWrap.appendChild(scanLine);
    scanWrap.appendChild(scanLabel);

    const metaBox = document.createElement('div');
    metaBox.className = 'tf-meta-box';
    const sLine = document.createElement('div');
    sLine.textContent = `Sender: ${extracted.sender?.email || extracted.sender?.name || 'Unknown'}`;
    const subLine = document.createElement('div');
    subLine.textContent = `Subject: ${extracted.subject || '(No Subject)'}`;
    metaBox.appendChild(sLine);
    metaBox.appendChild(subLine);

    const note = document.createElement('div');
    note.style.cssText = 'font-size:12px;color:#475569;text-align:center;';
    note.textContent = 'Email content is hidden until Stage-2 deep verification completes.';

    card.appendChild(head);
    card.appendChild(scanWrap);
    card.appendChild(metaBox);
    card.appendChild(note);
    overlay.appendChild(card);
    document.body.appendChild(overlay);
  }

  function showStage2DecisionModal(extracted, data, escalated = false) {
    ensureStyles();
    removeStage2Overlay();

    const cls = String(data?.classification || 'UNVERIFIED').toUpperCase();
    const isPhishing = cls === 'MALICIOUS' || String(data?.emailClassification || '').toUpperCase() === 'PHISHING';
    const isAdvertisement = Boolean(
      data?.isAdvertisement || String(data?.emailCategory || '').toUpperCase() === 'ADVERTISEMENT'
    );
    const isUnavailable = cls === 'SCAN_UNAVAILABLE';

    const overlay = document.createElement('div');
    overlay.id = 'tf-stage2-overlay';
    overlay.setAttribute('id', 'tf-stage2-overlay');

    const card = document.createElement('div');
    card.className = 'tf-stage2-card';

    const head = document.createElement('div');
    head.className = 'tf-modal-head';
    const brand = document.createElement('span');
    brand.className = 'tf-brand';
    brand.textContent = 'THREATFUSION AI • STAGE 2';
    const pill = document.createElement('span');
    pill.className = `tf-status-pill ${
      isPhishing ? 'tf-pill-danger' : isAdvertisement ? 'tf-pill-ad' : 'tf-pill-warn'
    }`;
    pill.textContent = isPhishing
      ? 'MALICIOUS'
      : isAdvertisement
      ? 'ADVERTISEMENT'
      : isUnavailable
      ? 'SCAN UNAVAILABLE'
      : 'UNVERIFIED';
    head.appendChild(brand);
    head.appendChild(pill);

    const headline = document.createElement('div');
    headline.style.cssText = 'font-size:18px;font-weight:800;margin-bottom:8px;color:#dc2626;';
    headline.textContent = isPhishing
      ? 'MALICIOUS EMAIL DETECTED — BLOCKED BEFORE PREVIEW'
      : isAdvertisement
      ? 'ADVERTISEMENT / PROMOTIONAL EMAIL DETECTED'
      : isUnavailable
      ? 'STAGE 2 SCAN UNAVAILABLE — COULD NOT VERIFY'
      : 'COULD NOT FULLY VERIFY EMAIL';

    const metaBox = document.createElement('div');
    metaBox.className = 'tf-meta-box';
    const riskTxt = data?.risk_score != null ? `${Number(data.risk_score).toFixed(1)}/100` : 'N/A';
    for (const lineText of [
      `Sender: ${extracted.sender?.email || extracted.sender?.name || 'Unknown'}`,
      `Subject: ${extracted.subject || '(No Subject)'}`,
      `Risk Score: ${riskTxt} | Category: ${data?.emailCategory || cls}`,
      `Reasons: ${(data?.reasons || ['No details']).slice(0, 3).join(' | ')}`,
    ]) {
      const div = document.createElement('div');
      div.textContent = lineText;
      metaBox.appendChild(div);
    }

    const btnRow = document.createElement('div');
    btnRow.className = 'tf-btn-row';

    if (isPhishing || isAdvertisement || cls === 'UNVERIFIED') {
      const trashBtn = document.createElement('button');
      trashBtn.id = 'tf-stage2-move-trash';
      trashBtn.className = 'tf-btn tf-btn-danger';
      trashBtn.textContent = 'Move to Trash';
      let trashArmed = false;
      trashBtn.addEventListener('click', async () => {
        if (!trashArmed) {
          trashArmed = true;
          trashBtn.textContent = 'Confirm Move to Trash';
          return;
        }
        trashBtn.disabled = true;
        trashBtn.textContent = 'Moving...';
        const res = await window.ThreatFusionEmailAdapter.moveOpenEmailToTrash();
        if (res.ok) {
          await sendRuntimeMessage({
            type: 'TF_EMAIL_MOVED_TO_TRASH',
            meta: {
              messageKey: extracted.messageKey,
              sender: extracted.sender?.email || extracted.sender?.name || 'unknown',
              subject: extracted.subject || '(No Subject)',
              classification: data?.emailCategory || cls,
              risk_score: data?.risk_score ?? 0,
              indicators: data?.reasons || [],
            },
          });
          removeStage2Overlay();
        } else {
          trashBtn.disabled = false;
          trashArmed = false;
          trashBtn.textContent = 'Move to Trash';
          const err = document.createElement('div');
          err.style.cssText = 'color:#f87171;font-size:12px;margin-top:8px;';
          err.textContent = res.reason;
          card.appendChild(err);
        }
      });
      btnRow.appendChild(trashBtn);
    }

    const previewBtn = document.createElement('button');
    previewBtn.id = 'tf-stage2-preview-anyway';
    previewBtn.className = isPhishing ? 'tf-btn tf-btn-warn' : 'tf-btn tf-btn-primary';
    previewBtn.textContent = 'Preview Anyway';
    previewBtn.addEventListener('click', () => {
      previewApprovedKeys.add(extracted.messageKey);
      removeStage2Overlay();
      renderBanner(extracted.mountTarget, data, escalated);
      highlightAndGuardSuspiciousLinks(extracted.linkEls, data.linkResults, isPhishing);
    });
    btnRow.appendChild(previewBtn);

    const rescanBtn = document.createElement('button');
    rescanBtn.id = 'tf-stage2-rescan';
    rescanBtn.className = 'tf-btn tf-btn-ghost';
    rescanBtn.textContent = 'Rescan Email';
    rescanBtn.addEventListener('click', () => {
      lastOpenSignature = '';
      scanVisibleEmail();
    });
    btnRow.appendChild(rescanBtn);

    const backBtn = document.createElement('button');
    backBtn.id = 'tf-stage2-return-inbox';
    backBtn.className = 'tf-btn tf-btn-ghost';
    backBtn.textContent = 'Return to Inbox';
    backBtn.addEventListener('click', () => {
      removeStage2Overlay();
      if (window.location.hash && !window.location.hash.endsWith('#inbox')) {
        window.location.hash = '#inbox';
      }
    });
    btnRow.appendChild(backBtn);

    card.appendChild(head);
    card.appendChild(headline);
    card.appendChild(metaBox);
    card.appendChild(btnRow);
    overlay.appendChild(card);
    document.body.appendChild(overlay);
  }

  let stage2InFlight = false;
  async function scanVisibleEmail({ explicit = false } = {}) {
    const adapter = window.ThreatFusionEmailAdapter;
    if (!adapter || !adapter.isSupportedPage()) return;
    if (stage2InFlight) return;
    if (!explicit && !stage2ArmedKey) {
      removeStage2Overlay();
      return;
    }

    const extracted = adapter.extractOpenEmail();
    if (!extracted) {
      removeStage2Overlay();
      return;
    }
    if (!explicit && stage2ArmedKey && extracted.messageKey !== stage2ArmedKey && !previewApprovedKeys.has(extracted.messageKey)) {
      return;
    }

    const sig = `${extracted.messageKey}::${extracted.subject}::${extracted.body.slice(0, 200)}::${extracted.links.length}`;
    if (sig === lastOpenSignature) return;
    lastOpenSignature = sig;

    const alreadyApproved = previewApprovedKeys.has(extracted.messageKey);
    if (!alreadyApproved) {
      showStage2ScanningOverlay(extracted);
    }

    stage2InFlight = true;
    let resp;
    try {
      resp = await sendRuntimeMessage({
        type: 'TF_SCAN_EMAIL',
        messageKey: extracted.messageKey,
        sender: extracted.sender,
        subject: extracted.subject,
        body: extracted.body,
        links: extracted.links,
        scanScope: 'deep_body',
        forceRescan: true,
      });
    } finally {
      stage2InFlight = false;
    }

    if (!resp?.ok) {
      if (!alreadyApproved) {
        showStage2DecisionModal(extracted, {
          classification: 'SCAN_UNAVAILABLE',
          emailCategory: 'SCAN_UNAVAILABLE',
          reasons: [resp?.error || 'Backend unreachable or timed out.'],
        });
      } else {
        lastOpenSignature = '';
      }
      return;
    }

    const data = resp.data;
    if (data?.status === 'DISABLED') {
      removeStage2Overlay();
      const existing = document.getElementById('tf-email-protection-banner');
      if (existing) existing.remove();
      return;
    }

    const prevCls = rowResultsByKey.get(extracted.messageKey)?.classification;
    const escalated = prevCls && prevCls !== 'MALICIOUS' && data.classification === 'MALICIOUS';
    rowResultsByKey.set(extracted.messageKey, data);

    const cls = String(data?.classification || 'UNVERIFIED').toUpperCase();
    const isPhishing = cls === 'MALICIOUS' || String(data?.emailClassification || '').toUpperCase() === 'PHISHING';
    const isAdvertisement = Boolean(
      data?.isAdvertisement || String(data?.emailCategory || '').toUpperCase() === 'ADVERTISEMENT'
    );
    const isSafe = cls === 'SAFE' && !isAdvertisement;

    if (alreadyApproved || isSafe) {
      removeStage2Overlay();
      renderBanner(extracted.mountTarget, data, Boolean(escalated));
      highlightAndGuardSuspiciousLinks(extracted.linkEls, data.linkResults, isPhishing);
      return;
    }

    showStage2DecisionModal(extracted, data, Boolean(escalated));
  }

  let lastMouseDownRow = null;
  let lastMouseDownAt = 0;

  function interceptRowActivation(event, { triggerScan = true } = {}) {
    const adapter = window.ThreatFusionEmailAdapter;
    if (!adapter || !adapter.isSupportedPage()) return;
    if (event.type !== 'click' && event.button !== undefined && event.button !== 0) return;
    const row = adapter.findInboxRowFromTarget(event.target);
    if (!row) return;
    if (row.dataset?.tfBypassIntercept === '1') return;
    if (adapter.isRowInteractiveControl(event.target)) return;

    const extracted = adapter.extractInboxRowData(row);
    const existing = extracted ? rowResultsByKey.get(extracted.messageKey) : null;
    if (existing?.classification === 'SAFE') {
      if (extracted?.messageKey) {
        stage2ArmedKey = extracted.messageKey;
      }
      return; // Already verified SAFE in Stage 1: allow native Gmail click to open, then Stage-2 deep scan runs
    }

    event.preventDefault();
    event.stopPropagation();
    if (typeof event.stopImmediatePropagation === 'function') {
      event.stopImmediatePropagation();
    }
    if (triggerScan) {
      const now = Date.now();
      if (event.type === 'mousedown') {
        lastMouseDownRow = row;
        lastMouseDownAt = now;
      } else if (event.type === 'click' && lastMouseDownRow === row && now - lastMouseDownAt < 400) {
        return;
      }
      if (extracted?.messageKey) {
        stage2ArmedKey = extracted.messageKey;
      }
      handlePreOpenRow(row, event.target);
    }
  }

  function onDocumentPointerDownCapture(event) {
    interceptRowActivation(event, { triggerScan: false });
  }

  function onDocumentMouseDownCapture(event) {
    interceptRowActivation(event, { triggerScan: true });
  }

  function onDocumentClickCapture(event) {
    interceptRowActivation(event, { triggerScan: true });
  }

  function onDocumentKeydownCapture(event) {
    if (event.key !== 'Enter' && event.key !== 'o') return;
    const adapter = window.ThreatFusionEmailAdapter;
    if (!adapter || !adapter.isSupportedPage()) return;
    const row =
      adapter.findInboxRowFromTarget(event.target) ||
      adapter.findInboxRowFromTarget(document.activeElement);
    if (!row) return;
    if (row.dataset?.tfBypassIntercept === '1') return;

    const extracted = adapter.extractInboxRowData(row);
    const existing = extracted ? rowResultsByKey.get(extracted.messageKey) : null;
    if (existing?.classification === 'SAFE') {
      if (extracted?.messageKey) {
        stage2ArmedKey = extracted.messageKey;
      }
      return;
    }

    event.preventDefault();
    event.stopPropagation();
    if (typeof event.stopImmediatePropagation === 'function') {
      event.stopImmediatePropagation();
    }
    if (extracted?.messageKey) {
      stage2ArmedKey = extracted.messageKey;
    }
    handlePreOpenRow(row, row);
  }

  document.addEventListener('pointerdown', onDocumentPointerDownCapture, true);
  document.addEventListener('mousedown', onDocumentMouseDownCapture, true);
  document.addEventListener('click', onDocumentClickCapture, true);
  document.addEventListener('keydown', onDocumentKeydownCapture, true);

  function isThreadHash(hash) {
    return /#[^/]+\/[A-Za-z0-9_-]{6,}/.test(String(hash || ''));
  }

  window.addEventListener?.('hashchange', () => {
    lastOpenSignature = '';
    if (!isThreadHash(window.location.hash)) {
      stage2ArmedKey = null;
      removeStage2Overlay();
      removeOverlay();
      setTimeout(() => {
        scanVisibleInboxRows();
      }, 100);
      return;
    }
    setTimeout(() => {
      if (stage2ArmedKey) {
        scanVisibleEmail();
      }
    }, 100);
  });

  window.addEventListener('tf-rescan-gmail-page', () => {
    lastOpenSignature = '';
    rowResultsByKey.clear();
    rowSigByKey.clear();
    scanVisibleInboxRows({ forceRescan: true, showOverlay: true });
    scanVisibleEmail();
  });

  chrome.storage?.onChanged?.addListener?.((changes, areaName) => {
    if (areaName !== 'local' || !changes.tf_settings?.newValue) return;
    const next = changes.tf_settings.newValue;
    const prevConsent = cachedSettings.emailScanningConsent;
    cachedSettings = { ...cachedSettings, ...next };
    if (!prevConsent && cachedSettings.emailScanningConsent) {
      scanVisibleInboxRows({ forceRescan: true });
    }
  });

  window.__tfEmailScannerTestApi = {
    refreshSettings,
    scanVisibleInboxRows,
    scanVisibleOpenEmail: () => scanVisibleEmail({ explicit: true }),
  };

  window.__tfEmailScannerController = {
    handlePreOpenRow,
    scanVisibleEmail,
    onDocumentClickCapture,
    onDocumentKeydownCapture,
    removeOverlay,
  };

  refreshSettings().then(() => {
    scanVisibleInboxRows({ showOverlay: true });
  });

  if (typeof MutationObserver !== 'undefined' && document.body) {
    const observer = new MutationObserver(() => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        scanVisibleInboxRows();
        if (stage2ArmedKey) {
          scanVisibleEmail();
        }
      }, 300);
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }
})();
