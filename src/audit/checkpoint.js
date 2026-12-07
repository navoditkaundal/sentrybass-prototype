'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

function sha256(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function canonicalizeCheckpoint(checkpoint) {
  return JSON.stringify({
    version: checkpoint.version,
    sequence: checkpoint.sequence,
    latestHash: checkpoint.latestHash,
    createdAt: checkpoint.createdAt,
  });
}

function createCheckpoint(log, checkpointPath) {
  if (!log || typeof log.getEntries !== 'function' ||
      typeof log.verify !== 'function') {
    throw new TypeError('A compatible audit log is required');
  }

  const verification = log.verify();

  if (!verification.valid) {
    throw new Error('Cannot checkpoint an invalid audit log');
  }

  const entries = log.getEntries();
  const latest = entries[entries.length - 1];

  const checkpoint = {
    version: 1,
    sequence: entries.length,
    latestHash: latest ? latest.hash : '0'.repeat(64),
    createdAt: new Date().toISOString(),
  };

  checkpoint.checkpointHash = sha256(canonicalizeCheckpoint(checkpoint));

  const absolutePath = path.resolve(checkpointPath);
  fs.mkdirSync(path.dirname(absolutePath), { recursive: true });

  const temporaryPath = `${absolutePath}.tmp`;

  fs.writeFileSync(
    temporaryPath,
    `${JSON.stringify(checkpoint, null, 2)}\n`,
    { encoding: 'utf8', mode: 0o600 }
  );

  fs.renameSync(temporaryPath, absolutePath);

  return checkpoint;
}

function verifyCheckpoint(log, checkpointPath) {
  try {
    const checkpoint = JSON.parse(
      fs.readFileSync(path.resolve(checkpointPath), 'utf8')
    );

    const expectedCheckpointHash = sha256(
      canonicalizeCheckpoint(checkpoint)
    );

    if (checkpoint.checkpointHash !== expectedCheckpointHash) {
      return {
        valid: false,
        reason: 'CHECKPOINT_HASH_MISMATCH',
      };
    }

    const verification = log.verify();

    if (!verification.valid) {
      return {
        valid: false,
        reason: 'AUDIT_LOG_INVALID',
        details: verification,
      };
    }

    const entries = log.getEntries();

    if (entries.length < checkpoint.sequence) {
      return {
        valid: false,
        reason: 'LOG_SHORTER_THAN_CHECKPOINT',
      };
    }

    const checkpointEntry =
      checkpoint.sequence === 0
        ? null
        : entries[checkpoint.sequence - 1];

    const actualHash = checkpointEntry
      ? checkpointEntry.hash
      : '0'.repeat(64);

    if (actualHash !== checkpoint.latestHash) {
      return {
        valid: false,
        reason: 'CHECKPOINT_HISTORY_MISMATCH',
      };
    }

    return {
      valid: true,
      checkpointSequence: checkpoint.sequence,
      currentSequence: entries.length,
    };
  } catch {
    return {
      valid: false,
      reason: 'CHECKPOINT_READ_FAILURE',
    };
  }
}

module.exports = {
  createCheckpoint,
  verifyCheckpoint,
};
