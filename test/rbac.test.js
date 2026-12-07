'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { authorize } = require('../src/auth/rbac');

test('administrator can register keys', () => {
  const result = authorize(
    { id: 'admin-01', role: 'administrator' },
    'key:register'
  );

  assert.equal(result.allowed, true);
  assert.equal(result.reason, 'PERMISSION_GRANTED');
});

test('operator can sign data', () => {
  const result = authorize(
    { id: 'operator-01', role: 'operator' },
    'crypto:sign'
  );

  assert.equal(result.allowed, true);
});

test('analyst can read key records', () => {
  const result = authorize(
    { id: 'analyst-01', role: 'analyst' },
    'key:read'
  );

  assert.equal(result.allowed, true);
});

test('analyst cannot sign data', () => {
  const result = authorize(
    { id: 'analyst-01', role: 'analyst' },
    'crypto:sign'
  );

  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'PERMISSION_DENIED');
});

test('auditor cannot register keys', () => {
  const result = authorize(
    { id: 'auditor-01', role: 'auditor' },
    'key:register'
  );

  assert.equal(result.allowed, false);
});

test('unknown roles are denied', () => {
  const result = authorize(
    { id: 'user-01', role: 'unknown-role' },
    'key:read'
  );

  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'UNKNOWN_ROLE');
});

test('missing identity is denied', () => {
  const result = authorize(null, 'key:read');

  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'INVALID_IDENTITY');
});

test('unknown actions are denied', () => {
  const result = authorize(
    { id: 'analyst-01', role: 'analyst' },
    'system:takeover'
  );

  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'PERMISSION_DENIED');
});
