import test from 'node:test';
import assert from 'node:assert/strict';

import {
  clearInMemoryApiKey,
  isPublicEndpoint,
  isTrustedApiBaseUrl,
  setInMemoryApiKey,
} from '../src/services/api.js';

test('isPublicEndpoint identifies unauthenticated health and auth status endpoints', () => {
  assert.equal(isPublicEndpoint('/api/health'), true);
  assert.equal(isPublicEndpoint('/api/url/health'), true);
  assert.equal(isPublicEndpoint('/api/auth/status'), true);
  assert.equal(isPublicEndpoint('/api/auth/logout'), true);
  assert.equal(isPublicEndpoint('/api/url/scan'), false);
  assert.equal(isPublicEndpoint('/api/intelligence/incidents'), false);
  assert.equal(isPublicEndpoint('/api/auth/session'), false);
});

test('isTrustedApiBaseUrl blocks remote HTTP and untrusted cross-origin URLs', () => {
  globalThis.window = { location: { origin: 'https://soc.example.com', href: 'https://soc.example.com/' } };
  try {
    assert.equal(isTrustedApiBaseUrl('').ok, true);
    assert.equal(isTrustedApiBaseUrl('https://soc.example.com').ok, true);
    assert.equal(isTrustedApiBaseUrl('http://remote-server.example.com').ok, false);
    assert.equal(isTrustedApiBaseUrl('https://other-origin.example.com').ok, false);
    assert.equal(isTrustedApiBaseUrl('not-a-valid-url://[').ok, false);
  } finally {
    delete globalThis.window;
    clearInMemoryApiKey();
  }
});

test('setInMemoryApiKey stores strictly in memory without requiring browser storage', () => {
  setInMemoryApiKey('   ');
  setInMemoryApiKey('ephemeral-test-token');
  assert.equal(typeof globalThis.localStorage, 'undefined');
  clearInMemoryApiKey();
});
