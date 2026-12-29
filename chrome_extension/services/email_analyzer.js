/**
 * Two-stage Email Phishing & Extracted-URL Analyzer (Stage A: Pre-Open, Stage B: Deep Scan).
 * - Respects explicit user consent (emailScanningConsent) and never stores raw email bodies.
 * - Combines email ML model (/api/email/scan), 4-state URL verification, sender/domain checks,
 *   and contextual keyword analysis without flagging legitimate emails on keywords alone.
 */

import { explainEmailBackend, scanEmailBackend } from './api_client.js';
import { getSettings } from './storage_service.js';
import { analyzeUrlWithCache, isScannableUrl } from './url_analyzer.js';

const KEYWORD_PATTERNS = [
  { label: 'Urgent account verification request', re: /\b(urgent|immediately|verify your account|confirm your identity|action required)\b/i },
  { label: 'Password reset request', re: /\b(password reset|reset your password|expired password|update credentials)\b/i },
  { label: 'Unexpected payment or invoice request', re: /\b(wire transfer|unpaid invoice|payment failed|billing update|refund)\b/i },
  { label: 'Account suspension threat', re: /\b(account suspended|will be closed|locked|restricted access|unauthorized login)\b/i },
  { label: 'Prize or reward claim', re: /\b(won a prize|claim your reward|lottery|gift card|congratulations winner)\b/i },
  { label: 'Confidential information request', re: /\b(ssn|social security|otp|pin code|bank account|credit card)\b/i },
  { label: 'Attachment or download prompt', re: /\b(open attachment|download invoice|enable macros|\.zip|\.exe)\b/i },
];

const BRAND_DOMAINS = {
  google: ['google.com', 'accounts.google.com', 'gmail.com'],
  microsoft: ['microsoft.com', 'outlook.com', 'live.com', 'office.com'],
  paypal: ['paypal.com'],
  amazon: ['amazon.com', 'amazon.in'],
  apple: ['apple.com', 'icloud.com'],
  github: ['github.com'],
  whatsapp: ['whatsapp.com'],
};

export function extractEmailSignals({ sender = null, subject = '', snippet = '', body = '', links = [] } = {}) {
  const senderName = String(sender?.name || '').trim();
  const senderEmail = String(sender?.email || '').trim().toLowerCase();
  const senderDomain = senderEmail.includes('@') ? senderEmail.split('@').pop() : '';
  const combinedText = `${subject}\n${snippet}\n${body}`.trim();

  const keywordSignals = [];
  for (const pat of KEYWORD_PATTERNS) {
    if (pat.re.test(combinedText)) {
      keywordSignals.push(pat.label);
    }
  }

  let senderMismatch = null;
  if (senderName && senderDomain) {
    const lowerName = senderName.toLowerCase();
    const isThirdPartyContext = /\b(sponsored|powered by|via|bootcamp|hackathon|workshop|event|meetup|webinar|partner|alert)\b/i.test(lowerName);
    if (!isThirdPartyContext) {
      for (const [brand, officialDomains] of Object.entries(BRAND_DOMAINS)) {
        if (lowerName.includes(brand)) {
          const matchesOfficial = officialDomains.some(
            (d) => senderDomain === d || senderDomain.endsWith(`.${d}`)
          );
          if (!matchesOfficial) {
            senderMismatch = `Display name references "${brand}" but sender domain is "${senderDomain}".`;
            break;
          }
        }
      }
    }
  }

  const scannableLinks = [...new Set((links || []).filter((l) => isScannableUrl(l)))].slice(0, 12);
  return {
    senderName,
    senderEmail,
    senderDomain,
    keywordSignals,
    senderMismatch,
    scannableLinks,
  };
}

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;
  async function runWorker() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await worker(items[current], current);
    }
  }
  const count = Math.min(Math.max(1, limit), items.length);
  await Promise.all(Array.from({ length: count }, () => runWorker()));
  return results;
}

export function classifyEmailAnalysis({
  emailResult = null,
  linkResults = [],
  emailScanningConsent = false,
  scanError = null,
} = {}) {
  const maliciousLinks = (linkResults || []).filter((l) =>
    ['MALICIOUS', 'GOVERNMENT_RESTRICTED'].includes(String(l.classification || l.prediction).toUpperCase())
  );
  const unverifiedLinks = (linkResults || []).filter((l) =>
    ['UNVERIFIED'].includes(String(l.classification || l.prediction).toUpperCase())
  );

  const mlPred = String(emailResult?.prediction || '').toUpperCase();
  const emailClassification = !emailScanningConsent
    ? 'CONSENT_REQUIRED'
    : emailResult
    ? (mlPred === 'BENIGN' ? 'LEGITIMATE' : mlPred)
    : scanError
    ? 'UNAVAILABLE'
    : 'NOT_SCANNED';

  const urlClassification = maliciousLinks.length > 0
    ? 'MALICIOUS'
    : unverifiedLinks.length > 0
    ? 'UNVERIFIED'
    : (linkResults || []).length > 0
    ? 'SAFE'
    : 'NOT_SCANNED';

  let classification = 'UNVERIFIED';
  if (scanError && !emailResult && maliciousLinks.length === 0) {
    classification = 'SCAN_UNAVAILABLE';
  } else if (maliciousLinks.length > 0) {
    classification = 'MALICIOUS';
  } else if (emailClassification === 'PHISHING') {
    // ML-only email suspicion without verified malicious URL stays UNVERIFIED in policy
    // while preserving emailClassification === 'PHISHING'
    classification = 'UNVERIFIED';
  } else if (!emailScanningConsent) {
    classification = 'UNVERIFIED';
  } else if (emailClassification === 'LEGITIMATE') {
    classification = 'SAFE';
  } else if (urlClassification === 'UNVERIFIED') {
    classification = 'UNVERIFIED';
  }

  return {
    classification,
    emailClassification,
    urlClassification,
  };
}

export async function analyzeEmailContent({
  messageKey = '',
  sender = null,
  subject = '',
  snippet = '',
  body = '',
  links = [],
  scanScope = 'deep_body',
  includeExplanation = false,
} = {}) {
  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    return {
      status: 'DISABLED',
      classification: 'NOT_SCANNED',
      prediction: 'NOT_SCANNED',
      scanScope,
      emailScanningConsent: Boolean(settings.emailScanningConsent),
      reasons: ['ThreatFusion protection is disabled in settings.'],
      linkResults: [],
      suspiciousLinks: [],
    };
  }

  const signals = extractEmailSignals({ sender, subject, snippet, body, links });
  const textToAnalyze = scanScope === 'deep_body'
    ? (body || snippet || '').trim()
    : (snippet || body || '').trim();

  let emailResult = null;
  let emailExplanation = null;
  let backendFailed = false;
  let backendError = null;

  if (settings.emailScanningConsent && (subject.trim() || textToAnalyze)) {
    try {
      emailResult = await scanEmailBackend({
        subject: subject.trim().slice(0, 300),
        body: textToAnalyze.slice(0, 8000),
      });
      if (includeExplanation) {
        try {
          emailExplanation = await explainEmailBackend({
            subject: subject.trim().slice(0, 300),
            body: textToAnalyze.slice(0, 8000),
          });
        } catch {
          emailExplanation = null;
        }
      }
    } catch (err) {
      backendFailed = true;
      backendError = err?.message || 'Backend unavailable';
    }
  }

  let linkResults = [];
  if (settings.urlScanningEnabled && signals.scannableLinks.length > 0) {
    linkResults = await mapWithConcurrency(signals.scannableLinks, 3, async (link) => {
      try {
        return await analyzeUrlWithCache(link);
      } catch (err) {
        return {
          url: link,
          status: 'UNAVAILABLE',
          classification: 'UNAVAILABLE',
          prediction: 'NOT_SCANNED',
          error: err?.message || 'Unavailable',
        };
      }
    });
  }

  const maliciousLinks = linkResults.filter((l) =>
    ['MALICIOUS', 'GOVERNMENT_RESTRICTED'].includes(String(l.classification || l.prediction).toUpperCase())
  );
  const unverifiedLinks = linkResults.filter((l) =>
    ['UNVERIFIED'].includes(String(l.classification || l.prediction).toUpperCase())
  );
  const unavailableLinks = linkResults.filter((l) => l.status === 'UNAVAILABLE');
  const suspiciousLinks = [...maliciousLinks, ...unverifiedLinks];

  const mlPred = String(emailResult?.prediction || '').toUpperCase();
  const mlIsPhishing = mlPred === 'PHISHING' || mlPred === 'MALICIOUS';
  const mlIsLegit = mlPred === 'LEGITIMATE' || mlPred === 'BENIGN';

  const policy = classifyEmailAnalysis({
    emailResult,
    linkResults,
    emailScanningConsent: settings.emailScanningConsent,
    scanError: backendFailed ? backendError : null,
  });
  let classification = policy.classification;
  let emailClassification = policy.emailClassification;
  const urlClassification = policy.urlClassification;

  const reasons = [];
  if (emailResult?.reasons) reasons.push(...emailResult.reasons);
  if (signals.senderMismatch) reasons.push(signals.senderMismatch);
  if (maliciousLinks.length > 0) {
    reasons.push(`${maliciousLinks.length} confirmed malicious/restricted link(s) detected.`);
  }
  if (signals.keywordSignals.length > 0 && (mlIsPhishing || maliciousLinks.length > 0 || signals.senderMismatch)) {
    reasons.push(`Contextual indicators: ${signals.keywordSignals.slice(0, 3).join(', ')}.`);
  }

  if (classification === 'SCAN_UNAVAILABLE') {
    reasons.push(`Email scanning unavailable: ${backendError || 'Backend unreachable or timed out.'}`);
  } else if (!settings.emailScanningConsent && classification !== 'MALICIOUS') {
    reasons.push('Email content scanning consent is disabled; only metadata/links were inspected.');
  } else if (classification === 'UNVERIFIED' && unverifiedLinks.length > 0) {
    reasons.push(`${unverifiedLinks.length} embedded link(s) could not be fully verified.`);
  } else if (classification === 'SAFE' && reasons.length === 0) {
    reasons.push(
      scanScope === 'inbox_preview'
        ? 'Stage A pre-open scan verified sender, subject, preview, and links as legitimate.'
        : 'Stage B deep body scan verified email content and links as legitimate.'
    );
  }

  const maxLinkRisk = linkResults.reduce(
    (acc, l) => Math.max(acc, Number(l.risk_score ?? 0)),
    0
  );
  const riskScore = emailResult?.risk_score != null
    ? Math.max(Number(emailResult.risk_score), maliciousLinks.length > 0 ? maxLinkRisk : 0)
    : maliciousLinks.length > 0
    ? maxLinkRisk
    : null;

  // Derive explainable category verdict (clearly separating ML from heuristics)
  const combinedLower = `${subject}\n${textToAnalyze}`.toLowerCase();
  const hasFraudRule = Boolean(
    signals.senderMismatch ||
      /\b(wire transfer|gift card|bank account|social security|unpaid invoice|claim your prize|lottery)\b/i.test(combinedLower)
  );
  const hasAdvertisementRule = /\b(unsubscribe|promotional|advertisement|sponsored|newsletter|manage alerts|job alert|limited time deal|discount|promo code|special offer|exclusive deal|sale ends|view in browser|marketing|opt out|free trial)\b/i.test(combinedLower);
  const hasMisleadingRule = /\b(act now|expires in \d+ hours|final warning|guaranteed winner)\b/i.test(combinedLower);

  const isAdvertisement = Boolean(
    hasAdvertisementRule &&
      maliciousLinks.length === 0 &&
      !signals.senderMismatch &&
      mlIsLegit &&
      !hasFraudRule
  );

  if (isAdvertisement && classification === 'UNVERIFIED' && settings.emailScanningConsent) {
    classification = 'SAFE';
  }

  let emailCategory = 'UNVERIFIED';
  if (classification === 'SCAN_UNAVAILABLE') {
    emailCategory = 'SCAN_UNAVAILABLE';
  } else if (classification === 'MALICIOUS' || emailClassification === 'PHISHING') {
    emailCategory = hasFraudRule && !mlIsPhishing ? 'FRAUDULENT' : 'PHISHING';
  } else if (isAdvertisement) {
    emailCategory = 'ADVERTISEMENT';
    reasons.push('Classified as Advertisement / Promotional email.');
  } else if (classification === 'SAFE') {
    emailCategory = 'GENUINE';
  } else if (hasFraudRule && (signals.senderMismatch || unverifiedLinks.length > 0)) {
    emailCategory = 'FRAUDULENT';
  } else if (hasMisleadingRule && unverifiedLinks.length > 0) {
    emailCategory = 'MISLEADING';
  } else if (signals.senderMismatch || unverifiedLinks.length > 0) {
    emailCategory = 'SUSPICIOUS';
  }

  const checksCompleted = [
    { id: 'sender', label: 'Sender reputation analysis', completed: Boolean(signals.senderEmail || signals.senderName) },
    { id: 'content', label: 'Email content analysis', completed: Boolean(emailResult) },
    { id: 'phishing', label: 'Phishing pattern detection', completed: Boolean(emailResult) },
    { id: 'fraud', label: 'Fraud and impersonation indicators', completed: true },
    { id: 'links', label: 'Suspicious link analysis', completed: signals.scannableLinks.length === 0 || linkResults.length > 0 },
    { id: 'verdict', label: 'Threat classification', completed: classification !== 'SCAN_UNAVAILABLE' },
  ];

  return {
    status: classification === 'SCAN_UNAVAILABLE' ? 'UNAVAILABLE' : 'SCANNED',
    messageKey,
    classification,
    emailCategory,
    isAdvertisement,
    prediction: isAdvertisement ? 'ADVERTISEMENT' : classification === 'MALICIOUS' ? 'PHISHING' : classification === 'SAFE' ? 'LEGITIMATE' : classification,
    emailClassification,
    urlClassification,
    scanScope,
    emailScanningConsent: Boolean(settings.emailScanningConsent),
    senderDisplay: signals.senderName || signals.senderEmail || 'Unknown Sender',
    senderEmail: signals.senderEmail,
    senderDomain: signals.senderDomain,
    subjectPreview: String(subject || '(No Subject)').slice(0, 120),
    keywordSignals: signals.keywordSignals,
    checksCompleted,
    confidence: emailResult?.confidence ?? null,
    risk_score: riskScore,
    reasons: [...new Set(reasons)].slice(0, 6),
    emailResult,
    emailExplanation,
    linkResults,
    suspiciousLinks,
    timestamp: new Date().toISOString(),
  };
}
