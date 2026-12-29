import assert from 'node:assert/strict';

import {
  classifyEmailVerdict,
  extractEmailIndicators,
  sanitizeHistoryRecord,
} from '../services/email_policy.js';
import { normalizeBaseUrl } from '../services/api_client.js';

// 1. Base URL normalization
assert.equal(normalizeBaseUrl('http://127.0.0.1:5000///'), 'http://127.0.0.1:5000');

// 2. Consent disabled -> CONSENT_REQUIRED
const noConsent = classifyEmailVerdict({ consentEnabled: false });
assert.equal(noConsent.category, 'CONSENT_REQUIRED');

// 3. Backend unavailable -> SCAN_UNAVAILABLE
const unavail = classifyEmailVerdict({ mlResult: null, consentEnabled: true });
assert.equal(unavail.category, 'SCAN_UNAVAILABLE');

// 4. Genuine email with ordinary keywords (not flagged on keywords alone)
const legitInd = extractEmailIndicators({
  sender: 'Portal <noreply@college.edu>',
  subject: 'Password reset confirmation',
  body: 'If you requested a password reset, no further action is needed.',
});
const genuine = classifyEmailVerdict({
  mlResult: { prediction: 'LEGITIMATE', risk_score: 12, confidence: 0.88, reasons: [] },
  indicators: legitInd,
  consentEnabled: true,
});
assert.equal(genuine.category, 'GENUINE');

// 5. Sender brand impersonation + phishing ML -> FRAUDULENT
const phishInd = extractEmailIndicators({
  sender: 'PayPal Support <alert@random-domain.example>',
  subject: 'Urgent Account Suspended',
  body: 'Send wire transfer immediately.',
});
const fraud = classifyEmailVerdict({
  mlResult: { prediction: 'PHISHING', risk_score: 95, confidence: 0.95, reasons: ['Phishing cues'] },
  indicators: phishInd,
  consentEnabled: true,
});
assert.equal(fraud.category, 'FRAUDULENT');

// 6. Sanitized history never persists raw body
const sanitized = sanitizeHistoryRecord({
  sender: 'a@b.com',
  subject: 'Test',
  body: 'SECRET_RAW_BODY_SHOULD_NOT_BE_STORED',
  category: 'GENUINE',
  risk_score: 10,
});
assert.equal('body' in sanitized, false);
assert.equal(JSON.stringify(sanitized).includes('SECRET_RAW_BODY'), false);

console.log('ALL_EMAIL_DASHBOARD_TESTS_PASSED');
