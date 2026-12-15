/**
 * Email phishing & extracted-URL analyzer service.
 * Respects explicit user consent (emailScanningConsent) and never stores raw email bodies.
 */

import { explainEmailBackend, scanEmailBackend } from './api_client.js';
import { getSettings } from './storage_service.js';
import { analyzeUrlWithCache, isScannableUrl } from './url_analyzer.js';

export async function analyzeEmailContent({ subject = '', body = '', links = [] }) {
  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    return { status: 'DISABLED', prediction: 'NOT_SCANNED' };
  }

  let emailResult = null;
  let emailExplanation = null;
  if (settings.emailScanningConsent && (subject.trim() || body.trim())) {
    emailResult = await scanEmailBackend({
      subject: subject.trim().slice(0, 300),
      body: body.trim().slice(0, 8000),
    });
    try {
      emailExplanation = await explainEmailBackend({
        subject: subject.trim().slice(0, 300),
        body: body.trim().slice(0, 8000),
      });
    } catch {
      emailExplanation = null;
    }
  }

  const uniqueLinks = [...new Set(links.filter((l) => isScannableUrl(l)))].slice(0, 15);
  const linkResults = [];
  if (settings.urlScanningEnabled) {
    for (const link of uniqueLinks) {
      try {
        const res = await analyzeUrlWithCache(link);
        linkResults.push(res);
      } catch (err) {
        linkResults.push({
          url: link,
          status: 'UNAVAILABLE',
          prediction: 'NOT_SCANNED',
          error: err.message,
        });
      }
    }
  }

  return {
    status: emailResult ? 'SCANNED' : 'LINKS_ONLY_OR_CONSENT_REQUIRED',
    emailScanningConsent: settings.emailScanningConsent,
    emailResult,
    emailExplanation,
    linkResults,
  };
}
