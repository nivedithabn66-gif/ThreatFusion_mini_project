/**
 * Email classification & privacy policy helpers for Email Scanning Dashboard.
 * Combines email_tfidf_lr_v1 ML output with explainable sender/fraud/spam/misleading checks.
 * Never persists raw email bodies.
 */

const BRAND_DOMAINS = {
  google: ['google.com', 'accounts.google.com', 'gmail.com'],
  microsoft: ['microsoft.com', 'outlook.com', 'live.com', 'office.com'],
  paypal: ['paypal.com'],
  amazon: ['amazon.com', 'amazon.in'],
  github: ['github.com'],
};

const KEYWORD_PATTERNS = [
  { label: 'Urgent account verification request', re: /\b(urgent|immediately|verify your account|confirm your identity|action required)\b/i },
  { label: 'Password reset request', re: /\b(password reset|reset your password|expired password|update credentials)\b/i },
  { label: 'Unexpected payment or invoice request', re: /\b(wire transfer|unpaid invoice|payment failed|billing update|refund)\b/i },
  { label: 'Account suspension threat', re: /\b(account suspended|will be closed|locked|restricted access|unauthorized login)\b/i },
  { label: 'Prize or reward claim', re: /\b(won a prize|claim your reward|lottery|gift card|congratulations winner)\b/i },
];

export function extractEmailIndicators({ sender = '', subject = '', body = '' } = {}) {
  const senderStr = String(sender || '').trim().toLowerCase();
  const senderDomain = senderStr.includes('@') ? senderStr.split('@').pop().replace(/>$/, '') : '';
  const combined = `${subject}\n${body}`;

  const keywordSignals = KEYWORD_PATTERNS
    .filter((p) => p.re.test(combined))
    .map((p) => p.label);

  let senderMismatch = null;
  if (senderStr && senderDomain) {
    for (const [brand, domains] of Object.entries(BRAND_DOMAINS)) {
      if (senderStr.includes(brand) && !domains.some((d) => senderDomain === d || senderDomain.endsWith(`.${d}`))) {
        senderMismatch = `Sender references "${brand}" using non-official domain "${senderDomain}".`;
        break;
      }
    }
  }

  const hasFraudCue = Boolean(
    senderMismatch || /\b(wire transfer|gift card|bank account|social security|claim your prize|lottery)\b/i.test(combined)
  );
  const hasSpamCue = /\b(unsubscribe|promotional offer|limited time deal|free trial)\b/i.test(combined);
  const hasMisleadingCue = /\b(act now|final warning|guaranteed winner)\b/i.test(combined);

  return { senderDomain, keywordSignals, senderMismatch, hasFraudCue, hasSpamCue, hasMisleadingCue };
}

export function classifyEmailVerdict({ mlResult = null, indicators = {}, consentEnabled = true } = {}) {
  if (!consentEnabled) {
    return {
      category: 'CONSENT_REQUIRED',
      severity: 'info',
      headline: 'CONSENT REQUIRED – Enable Email Content Scanning to analyze email text.',
      reasons: ['Email content scanning consent is disabled.'],
    };
  }
  if (!mlResult) {
    return {
      category: 'SCAN_UNAVAILABLE',
      severity: 'warn',
      headline: 'EMAIL SCAN UNAVAILABLE – VERIFICATION COULD NOT BE COMPLETED.',
      reasons: ['Backend email ML service is unreachable or timed out.'],
    };
  }

  const mlPred = String(mlResult.prediction || '').toUpperCase();
  const mlPhishing = mlPred === 'PHISHING' || mlPred === 'MALICIOUS';
  const reasons = [...(mlResult.reasons || [])];
  if (indicators.senderMismatch) reasons.push(indicators.senderMismatch);
  if (indicators.keywordSignals?.length && (mlPhishing || indicators.senderMismatch)) {
    reasons.push(...indicators.keywordSignals.slice(0, 2));
  }

  if (mlPhishing) {
    return {
      category: indicators.hasFraudCue ? 'FRAUDULENT' : 'PHISHING',
      severity: 'danger',
      headline: 'THREAT DETECTED – THIS EMAIL MAY BE UNSAFE',
      reasons: [...new Set(reasons)],
    };
  }
  if (indicators.senderMismatch) {
    return {
      category: indicators.hasFraudCue ? 'FRAUDULENT' : 'SUSPICIOUS',
      severity: 'warn',
      headline: 'CAUTION – THIS EMAIL REQUIRES YOUR ATTENTION',
      reasons: [...new Set(reasons)],
    };
  }
  if (indicators.hasMisleadingCue) {
    return {
      category: 'MISLEADING',
      severity: 'warn',
      headline: 'CAUTION – MISLEADING LANGUAGE INDICATORS DETECTED',
      reasons: [...new Set(reasons)],
    };
  }
  if (indicators.hasSpamCue) {
    return {
      category: 'SPAM',
      severity: 'warn',
      headline: 'PROMOTIONAL / SPAM INDICATORS DETECTED',
      reasons: [...new Set(reasons)],
    };
  }
  return {
    category: 'GENUINE',
    severity: 'safe',
    headline: 'EMAIL VERIFIED – NO SIGNIFICANT THREATS DETECTED',
    reasons: reasons.length > 0 ? reasons : ['Classified as legitimate by email_tfidf_lr_v1.'],
  };
}

export function sanitizeHistoryRecord(entry) {
  // Never store raw email body persistently
  return {
    sender: String(entry.sender || 'unknown').slice(0, 120),
    subject: String(entry.subject || '(No Subject)').slice(0, 120),
    category: String(entry.category || 'UNVERIFIED'),
    risk_score: entry.risk_score ?? null,
    confidence: entry.confidence ?? null,
    reasons: Array.isArray(entry.reasons) ? entry.reasons.slice(0, 5) : [],
    timestamp: entry.timestamp || new Date().toISOString(),
  };
}
