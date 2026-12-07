'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  createCryptoService,
} = require('../src/crypto/crypto-service');

const trustedContext = {
  sourceIp: '192.168.1.10',
  trustedIps: ['192.168.1.10'],
  hour: 10,
  workingHours: { start: 9, end: 17 },
  recentFailedAttempts: 0,
};

test('authorized operator can sign data', () => {
  const service = createCryptoService();

  const result = service.signData(
    { id: 'operator-01', role: 'operator' },
    'SentryBaaS-S test message',
    trustedContext
  );

  assert.equal(result.success, true);
  assert.equal(typeof result.signature, 'string');
});

test('valid signature verifies successfully', () => {
  const service = createCryptoService();
  const message = 'Research prototype message';

  const signed = service.signData(
    { id: 'operator-01', role: 'operator' },
    message,
    trustedContext
  );

  const verified = service.verifySignature(
    message,
    signed.signature
  );

  assert.equal(verified.valid, true);
});

test('modified data fails verification', () => {
  const service = createCryptoService();

  const signed = service.signData(
    { id: 'operator-01', role: 'operator' },
    'Original message',
    trustedContext
  );

  const verified = service.verifySignature(
    'Modified message',
    signed.signature
  );

  assert.equal(verified.valid, false);
});

test('analyst cannot sign data', () => {
  const service = createCryptoService();

  const result = service.signData(
    { id: 'analyst-01', role: 'analyst' },
    'Unauthorized signing attempt',
    trustedContext
  );

  assert.equal(result.success, false);
  assert.equal(result.error, 'PERMISSION_DENIED');
});

test('high-risk operator cannot sign data', () => {
  const service = createCryptoService();

  const result = service.signData(
    { id: 'operator-01', role: 'operator' },
    'High-risk signing attempt',
    {
      ...trustedContext,
      sourceIp: '203.0.113.50',
      hour: 22,
      recentFailedAttempts: 3,
    }
  );

  assert.equal(result.success, false);
  assert.equal(result.error, 'HIGH_RISK');
});

test('invalid signing data is rejected', () => {
  const service = createCryptoService();

  const result = service.signData(
    { id: 'operator-01', role: 'operator' },
    '',
    trustedContext
  );

  assert.equal(result.success, false);
  assert.equal(result.error, 'INVALID_DATA');
});

test('public key is available in PEM format', () => {
  const service = createCryptoService();
  const publicKey = service.getPublicKey();

  assert.match(publicKey, /BEGIN PUBLIC KEY/);
});

test('invalid verification input is rejected', () => {
  const service = createCryptoService();

  const result = service.verifySignature('', '');

  assert.equal(result.valid, false);
  assert.equal(result.error, 'INVALID_INPUT');
});
