"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const { createRegistryService } = require("../src/blockchain/registry-service");

const registry = createRegistryService();

function sampleCheckpoint(sequence, hashCharacter = "a") {
  return {
    version: 1,
    sequence,
    latestHash: "b".repeat(64),
    createdAt: new Date().toISOString(),
    checkpointHash: hashCharacter.repeat(64),
  };
}

test("valid checkpoint can be anchored on the blockchain", async () => {
  const checkpoint = sampleCheckpoint(900001, "a");

  const result = await registry.anchorCheckpoint(checkpoint);

  assert.equal(result.anchored || result.alreadyAnchored, true);

  assert.equal(result.sequence, checkpoint.sequence);
  assert.equal(
    result.checkpointHash.toLowerCase(),
    `0x${checkpoint.checkpointHash}`.toLowerCase(),
  );

  if (result.anchored) {
    assert.ok(result.transactionHash);
    assert.ok(result.blockNumber >= 0);
  }
});

test("anchored checkpoint matches the blockchain record", async () => {
  const checkpoint = sampleCheckpoint(900002, "c");

  await registry.anchorCheckpoint(checkpoint);

  const result = await registry.verifyCheckpoint(checkpoint);

  assert.equal(result.exists, true);
  assert.equal(result.matches, true);
});

test("modified checkpoint hash does not match the blockchain", async () => {
  const original = sampleCheckpoint(900003, "d");

  await registry.anchorCheckpoint(original);

  const modified = {
    ...original,
    checkpointHash: "e".repeat(64),
  };

  const result = await registry.verifyCheckpoint(modified);

  assert.equal(result.exists, true);
  assert.equal(result.matches, false);
});

test("different hash cannot replace an existing checkpoint", async () => {
  const original = sampleCheckpoint(900004, "f");

  await registry.anchorCheckpoint(original);

  const modified = {
    ...original,
    checkpointHash: "1".repeat(64),
  };

  await assert.rejects(
    () => registry.anchorCheckpoint(modified),
    /already anchored with a different hash/,
  );
});
