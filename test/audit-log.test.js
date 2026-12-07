'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  createAuditLog,
  GENESIS_HASH,
} = require('../src/audit/audit-log');

function sampleEvent(overrides = {}) {
  return {
    actorId: 'operator-01',
    role: 'operator',
    action: 'crypto:sign',
    decision: 'ALLOW',
    reason: 'PERMISSION_GRANTED',
    ...overrides,
  };
}

test('first event links to the genesis hash', () => {
  const log = createAuditLog();
  const entry = log.append(sampleEvent());

  assert.equal(entry.sequence, 1);
  assert.equal(entry.previousHash, GENESIS_HASH);
});

test('multiple events form a valid hash chain', () => {
  const log = createAuditLog();

  log.append(sampleEvent());
  log.append(sampleEvent({ action: 'crypto:verify' }));
  log.append(sampleEvent({
    decision: 'DENY',
    reason: 'HIGH_RISK',
  }));

  assert.deepEqual(log.verify(), {
    valid: true,
    entriesVerified: 3,
  });
});

test('modified event content is detected', () => {
  const original = createAuditLog();

  original.append(sampleEvent());
  original.append(sampleEvent({ action: 'crypto:verify' }));

  const tamperedEntries = original.getEntries();
  tamperedEntries[0].action = 'system:takeover';

  const tamperedLog = createAuditLog(tamperedEntries);
  const result = tamperedLog.verify();

  assert.equal(result.valid, false);
  assert.equal(result.reason, 'HASH_MISMATCH');
});

test('broken chain link is detected', () => {
  const original = createAuditLog();

  original.append(sampleEvent());
  original.append(sampleEvent({ action: 'crypto:verify' }));

  const tamperedEntries = original.getEntries();
  tamperedEntries[1].previousHash = 'f'.repeat(64);

  const tamperedLog = createAuditLog(tamperedEntries);
  const result = tamperedLog.verify();

  assert.equal(result.valid, false);
  assert.equal(result.reason, 'BROKEN_CHAIN');
});

test('invalid sequence number is detected', () => {
  const original = createAuditLog();

  original.append(sampleEvent());

  const tamperedEntries = original.getEntries();
  tamperedEntries[0].sequence = 99;

  const tamperedLog = createAuditLog(tamperedEntries);
  const result = tamperedLog.verify();

  assert.equal(result.valid, false);
  assert.equal(result.reason, 'INVALID_SEQUENCE');
});

test('restored records retain their original timestamps and hashes', () => {
  const original = createAuditLog();

  original.append(sampleEvent());
  original.append(sampleEvent({ action: 'crypto:verify' }));

  const before = original.getEntries();
  const restored = createAuditLog(before);
  const after = restored.getEntries();

  assert.deepEqual(after, before);
  assert.deepEqual(restored.verify(), {
    valid: true,
    entriesVerified: 2,
  });
});

test('invalid audit events are rejected', () => {
  const log = createAuditLog();

  assert.throws(
    () => log.append({ actorId: 'operator-01' }),
    /Invalid audit event/
  );
});

test('empty audit log verifies successfully', () => {
  const log = createAuditLog();

  assert.deepEqual(log.verify(), {
    valid: true,
    entriesVerified: 0,
  });
});
