'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  calculateRisk,
  authorizeWithRisk,
} = require('../src/auth/risk-engine');

const trustedContext = {
  sourceIp: '192.168.1.10',
  trustedIps: ['192.168.1.10'],
  hour: 10,
  workingHours: { start: 9, end: 17 },
  recentFailedAttempts: 0,
};

test('trusted activity receives a normal risk score', () => {
  const result = calculateRisk(trustedContext);

  assert.equal(result.score, 0);
  assert.equal(result.level, 'NORMAL');
});

test('unfamiliar IP produces a restricted score', () => {
  const result = calculateRisk({
    ...trustedContext,
    sourceIp: '203.0.113.50',
  });

  assert.equal(result.score, 30);
  assert.equal(result.level, 'RESTRICTED');
  assert.ok(result.factors.includes('UNFAMILIAR_IP'));
});

test('unusual time adds risk points', () => {
  const result = calculateRisk({
    ...trustedContext,
    hour: 22,
  });

  assert.equal(result.score, 15);
  assert.equal(result.level, 'NORMAL');
  assert.ok(result.factors.includes('UNUSUAL_TIME'));
});

test('repeated failures add risk points', () => {
  const result = calculateRisk({
    ...trustedContext,
    recentFailedAttempts: 3,
  });

  assert.equal(result.score, 35);
  assert.equal(result.level, 'RESTRICTED');
});

test('combined risk factors trigger high risk', () => {
  const result = calculateRisk({
    ...trustedContext,
    sourceIp: '203.0.113.50',
    hour: 22,
    recentFailedAttempts: 3,
  });

  assert.equal(result.score, 80);
  assert.equal(result.level, 'HIGH');
});

test('invalid context fails closed', () => {
  const result = calculateRisk({
    ...trustedContext,
    hour: 99,
  });

  assert.equal(result.score, 100);
  assert.equal(result.level, 'HIGH');
});

test('low-risk operator can sign data', () => {
  const result = authorizeWithRisk(
    { id: 'operator-01', role: 'operator' },
    'crypto:sign',
    trustedContext
  );

  assert.equal(result.allowed, true);
  assert.equal(result.decision, 'ALLOW');
});

test('restricted operator cannot sign data', () => {
  const result = authorizeWithRisk(
    { id: 'operator-01', role: 'operator' },
    'crypto:sign',
    {
      ...trustedContext,
      sourceIp: '203.0.113.50',
    }
  );

  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'RESTRICTED_ACTION');
});

test('restricted analyst can read records', () => {
  const result = authorizeWithRisk(
    { id: 'analyst-01', role: 'analyst' },
    'key:read',
    {
      ...trustedContext,
      sourceIp: '203.0.113.50',
    }
  );

  assert.equal(result.allowed, true);
  assert.equal(result.decision, 'RESTRICT');
});

test('high-risk activity is denied', () => {
  const result = authorizeWithRisk(
    { id: 'operator-01', role: 'operator' },
    'crypto:sign',
    {
      ...trustedContext,
      sourceIp: '203.0.113.50',
      hour: 22,
      recentFailedAttempts: 3,
    }
  );

  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'HIGH_RISK');
});

test('RBAC denial cannot be overridden by low risk', () => {
  const result = authorizeWithRisk(
    { id: 'analyst-01', role: 'analyst' },
    'crypto:sign',
    trustedContext
  );

  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'PERMISSION_DENIED');
});
