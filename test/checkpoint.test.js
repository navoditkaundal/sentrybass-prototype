'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  createPersistentAuditLog,
} = require('../src/audit/persistent-audit-log');

const {
  createCheckpoint,
  verifyCheckpoint,
} = require('../src/audit/checkpoint');

function setup() {
  const directory = fs.mkdtempSync(
    path.join(os.tmpdir(), 'sentrybaas-checkpoint-')
  );

  const log = createPersistentAuditLog(
    path.join(directory, 'audit.jsonl')
  );

  const checkpointPath = path.join(directory, 'checkpoint.json');

  return {
    directory,
    log,
    checkpointPath,
    cleanup() {
      fs.rmSync(directory, { recursive: true, force: true });
    },
  };
}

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

test('checkpoint records the latest sequence and hash', (t) => {
  const state = setup();
  t.after(state.cleanup);

  state.log.append(sampleEvent());
  const latest = state.log.append(
    sampleEvent({ action: 'crypto:verify' })
  );

  const checkpoint = createCheckpoint(
    state.log,
    state.checkpointPath
  );

  assert.equal(checkpoint.sequence, 2);
  assert.equal(checkpoint.latestHash, latest.hash);
});

test('valid checkpoint verifies against the audit history', (t) => {
  const state = setup();
  t.after(state.cleanup);

  state.log.append(sampleEvent());
  createCheckpoint(state.log, state.checkpointPath);

  const result = verifyCheckpoint(
    state.log,
    state.checkpointPath
  );

  assert.equal(result.valid, true);
  assert.equal(result.checkpointSequence, 1);
});

test('new valid entries do not invalidate an earlier checkpoint', (t) => {
  const state = setup();
  t.after(state.cleanup);

  state.log.append(sampleEvent());
  createCheckpoint(state.log, state.checkpointPath);

  state.log.append(sampleEvent({ action: 'crypto:verify' }));

  const result = verifyCheckpoint(
    state.log,
    state.checkpointPath
  );

  assert.equal(result.valid, true);
  assert.equal(result.checkpointSequence, 1);
  assert.equal(result.currentSequence, 2);
});

test('tampered checkpoint content is detected', (t) => {
  const state = setup();
  t.after(state.cleanup);

  state.log.append(sampleEvent());
  createCheckpoint(state.log, state.checkpointPath);

  const checkpoint = JSON.parse(
    fs.readFileSync(state.checkpointPath, 'utf8')
  );

  checkpoint.latestHash = 'f'.repeat(64);

  fs.writeFileSync(
    state.checkpointPath,
    JSON.stringify(checkpoint),
    'utf8'
  );

  const result = verifyCheckpoint(
    state.log,
    state.checkpointPath
  );

  assert.equal(result.valid, false);
  assert.equal(result.reason, 'CHECKPOINT_HASH_MISMATCH');
});

test('checkpoint detects a shortened audit log', (t) => {
  const state = setup();
  t.after(state.cleanup);

  state.log.append(sampleEvent());
  state.log.append(sampleEvent({ action: 'crypto:verify' }));

  createCheckpoint(state.log, state.checkpointPath);

  // Simulate deletion of the last persisted event.
  const entries = state.log.getEntries();
  fs.writeFileSync(
    state.log.filePath,
    `${JSON.stringify(entries[0])}\n`,
    'utf8'
  );

  const shortenedLog = createPersistentAuditLog(state.log.filePath);

  const result = verifyCheckpoint(
    shortenedLog,
    state.checkpointPath
  );

  assert.equal(result.valid, false);
  assert.equal(result.reason, 'LOG_SHORTER_THAN_CHECKPOINT');
});

test('checkpoint cannot be created from an invalid log', (t) => {
  const state = setup();
  t.after(state.cleanup);

  state.log.append(sampleEvent());

  const entries = state.log.getEntries();
  entries[0].action = 'tampered';

  fs.writeFileSync(
    state.log.filePath,
    `${JSON.stringify(entries[0])}\n`,
    'utf8'
  );

  assert.throws(
    () => createPersistentAuditLog(state.log.filePath),
    /Audit integrity failure/
  );
});
