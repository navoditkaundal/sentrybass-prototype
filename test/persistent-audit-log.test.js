"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { mock } = require("node:test");

const {
  createPersistentAuditLog,
} = require("../src/audit/persistent-audit-log");

function makeTempLog() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentrybaas-audit-"));

  return {
    directory,
    filePath: path.join(directory, "audit.jsonl"),
    cleanup() {
      fs.rmSync(directory, { recursive: true, force: true });
    },
  };
}

function sampleEvent(overrides = {}) {
  return {
    actorId: "operator-01",
    role: "operator",
    action: "crypto:sign",
    decision: "ALLOW",
    reason: "PERMISSION_GRANTED",
    ...overrides,
  };
}

test("persistent audit log writes records to disk", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const log = createPersistentAuditLog(temp.filePath);
  log.append(sampleEvent());

  assert.equal(fs.existsSync(temp.filePath), true);

  const lines = fs.readFileSync(temp.filePath, "utf8").trim().split("\n");

  assert.equal(lines.length, 1);
  assert.equal(JSON.parse(lines[0]).sequence, 1);
});

test("records survive reloading the audit service", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const first = createPersistentAuditLog(temp.filePath);
  first.append(sampleEvent());
  first.append(sampleEvent({ action: "crypto:verify" }));

  const beforeRestart = first.getEntries();

  // A new instance simulates an application restart.
  const second = createPersistentAuditLog(temp.filePath);

  assert.deepEqual(second.getEntries(), beforeRestart);
  assert.deepEqual(second.verify(), {
    valid: true,
    entriesVerified: 2,
  });
});

test("new records continue the existing chain after reload", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const first = createPersistentAuditLog(temp.filePath);
  const firstRecord = first.append(sampleEvent());

  const second = createPersistentAuditLog(temp.filePath);
  const secondRecord = second.append(sampleEvent({ action: "crypto:verify" }));

  assert.equal(secondRecord.sequence, 2);
  assert.equal(secondRecord.previousHash, firstRecord.hash);
  assert.equal(second.verify().valid, true);
});

test("tampered persisted content is detected on reload", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const log = createPersistentAuditLog(temp.filePath);
  log.append(sampleEvent());

  const record = JSON.parse(fs.readFileSync(temp.filePath, "utf8").trim());

  record.action = "system:takeover";

  fs.writeFileSync(temp.filePath, `${JSON.stringify(record)}\n`, "utf8");

  assert.throws(
    () => createPersistentAuditLog(temp.filePath),
    /Audit integrity failure/,
  );
});

test("malformed JSON is rejected", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  fs.writeFileSync(temp.filePath, "{not valid JSON}\n", "utf8");

  assert.throws(() => createPersistentAuditLog(temp.filePath), /invalid JSON/);
});

test("invalid audit events are rejected", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const log = createPersistentAuditLog(temp.filePath);

  assert.throws(
    () => log.append({ actorId: "operator-01" }),
    /Invalid audit event/,
  );
});

test("verification detects persisted tampering after initialization", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const log = createPersistentAuditLog(temp.filePath);
  log.append(sampleEvent());
  log.append(sampleEvent({ action: "crypto:verify" }));

  const records = fs
    .readFileSync(temp.filePath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));

  records[0].action = "system:takeover";

  fs.writeFileSync(
    temp.filePath,
    `${records.map((record) => JSON.stringify(record)).join("\n")}\n`,
    "utf8",
  );

  assert.equal(log.verify().valid, false);
});

test("verification detects disk and memory mismatches", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const log = createPersistentAuditLog(temp.filePath);
  log.append(sampleEvent());

  const record = {
    ...log.getEntries()[0],
    reason: "MODIFIED_ON_DISK",
  };

  fs.writeFileSync(temp.filePath, `${JSON.stringify(record)}\n`, "utf8");

  assert.deepEqual(log.verify(), {
    valid: false,
    reason: "PERSISTED_HASH_MISMATCH",
    invalidIndex: 0,
  });
});

test("failed persistence restores the previous audit state", (t) => {
  const temp = makeTempLog();
  t.after(temp.cleanup);

  const log = createPersistentAuditLog(temp.filePath);

  log.append(sampleEvent());

  const beforeEntries = log.getEntries();
  const beforeDisk = fs.readFileSync(temp.filePath, "utf8");

  const appendMock = mock.method(fs, "appendFileSync", () => {
    throw new Error("Simulated disk failure");
  });

  try {
    assert.throws(
      () => log.append(sampleEvent({ action: "crypto:verify" })),
      /Could not persist audit record: Simulated disk failure/,
    );
  } finally {
    appendMock.mock.restore();
  }

  assert.deepEqual(log.getEntries(), beforeEntries);
  assert.equal(fs.readFileSync(temp.filePath, "utf8"), beforeDisk);
  assert.deepEqual(log.verify(), {
    valid: true,
    entriesVerified: 1,
  });
});
