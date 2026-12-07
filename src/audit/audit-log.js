'use strict';

const crypto = require('node:crypto');

const GENESIS_HASH = '0'.repeat(64);

function sha256(value) {
  return crypto
    .createHash('sha256')
    .update(value, 'utf8')
    .digest('hex');
}

function canonicalizeEvent(event) {
  return JSON.stringify({
    sequence: event.sequence,
    timestamp: event.timestamp,
    actorId: event.actorId,
    role: event.role,
    action: event.action,
    decision: event.decision,
    reason: event.reason,
    previousHash: event.previousHash,
  });
}

function calculateEventHash(event) {
  return sha256(canonicalizeEvent(event));
}

function validateEvent(event) {
  if (
    !event ||
    typeof event.actorId !== 'string' ||
    typeof event.role !== 'string' ||
    typeof event.action !== 'string' ||
    typeof event.decision !== 'string' ||
    typeof event.reason !== 'string'
  ) {
    throw new TypeError('Invalid audit event');
  }
}

function createAuditLog(initialEntries = []) {
  if (!Array.isArray(initialEntries)) {
    throw new TypeError('Initial audit entries must be an array');
  }

  // Clone the records so callers cannot mutate internal state
  // through references supplied to this constructor.
  const entries = initialEntries.map((entry) => ({ ...entry }));

  const log = {
    append(event) {
      validateEvent(event);

      const record = {
        sequence: entries.length + 1,
        timestamp: new Date().toISOString(),
        actorId: event.actorId,
        role: event.role,
        action: event.action,
        decision: event.decision,
        reason: event.reason,
        previousHash:
          entries.length === 0
            ? GENESIS_HASH
            : entries[entries.length - 1].hash,
      };

      record.hash = calculateEventHash(record);
      entries.push(record);

      return { ...record };
    },

    getEntries() {
      return entries.map((entry) => ({ ...entry }));
    },

    verify() {
      let expectedPreviousHash = GENESIS_HASH;

      for (let index = 0; index < entries.length; index += 1) {
        const entry = entries[index];

        if (entry.sequence !== index + 1) {
          return {
            valid: false,
            invalidIndex: index,
            reason: 'INVALID_SEQUENCE',
          };
        }

        if (entry.previousHash !== expectedPreviousHash) {
          return {
            valid: false,
            invalidIndex: index,
            reason: 'BROKEN_CHAIN',
          };
        }

        if (entry.hash !== calculateEventHash(entry)) {
          return {
            valid: false,
            invalidIndex: index,
            reason: 'HASH_MISMATCH',
          };
        }

        expectedPreviousHash = entry.hash;
      }

      return {
        valid: true,
        entriesVerified: entries.length,
      };
    },
  };

  return log;
}

module.exports = {
  GENESIS_HASH,
  createAuditLog,
  calculateEventHash,
};
