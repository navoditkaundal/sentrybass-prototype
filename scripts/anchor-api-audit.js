"use strict";

const path = require("node:path");

const {
  createPersistentAuditLog,
} = require("../src/audit/persistent-audit-log");

const {
  createCheckpoint,
  verifyCheckpoint: verifyLocalCheckpoint,
} = require("../src/audit/checkpoint");

const {
  createRegistryService,
} = require("../src/blockchain/registry-service");

async function main() {
  const root = path.resolve(__dirname, "..");

  const auditPath = path.join(
    root,
    "data/audit/api-audit.jsonl"
  );

  const checkpointPath = path.join(
    root,
    "data/checkpoints/api-audit-checkpoint.json"
  );

  console.log("\n=== SentryBaaS-S API Audit Blockchain Integration ===\n");

  // 1. Load and verify the API's existing persistent audit log.
  const auditLog = createPersistentAuditLog(auditPath);
  const auditVerification = auditLog.verify();

  if (!auditVerification.valid) {
    throw new Error("API audit log integrity verification failed");
  }

  const entries = auditLog.getEntries();

  if (entries.length === 0) {
    throw new Error("Cannot checkpoint an empty API audit log");
  }

  console.log("1. API audit log verified");
  console.log("   Entries:", entries.length);
  console.log(
    "   Latest sequence:",
    entries[entries.length - 1].sequence
  );

  // 2. Generate a checkpoint from the verified API audit log.
  const checkpoint = createCheckpoint(
    auditLog,
    checkpointPath
  );

  console.log("\n2. API audit checkpoint created");
  console.log("   Sequence:", checkpoint.sequence);
  console.log("   Latest audit hash:", checkpoint.latestHash);
  console.log("   Checkpoint hash:", checkpoint.checkpointHash);

  // 3. Verify the checkpoint against the API audit history.
  const localVerification = verifyLocalCheckpoint(
    auditLog,
    checkpointPath
  );

  if (!localVerification.valid) {
    throw new Error(
      `Local checkpoint verification failed: ${localVerification.reason}`
    );
  }

  console.log("\n3. Local checkpoint verification passed");

  // 4. Anchor the checkpoint on the configured blockchain.
  const registry = createRegistryService();
  const anchorResult = await registry.anchorCheckpoint(checkpoint);

  console.log("\n4. Blockchain anchoring result");
  console.log(JSON.stringify(anchorResult, null, 2));

  // 5. Retrieve and compare the on-chain checkpoint.
  const blockchainVerification =
    await registry.verifyCheckpoint(checkpoint);

  console.log("\n5. Blockchain verification result");
  console.log(JSON.stringify(blockchainVerification, null, 2));

  if (!blockchainVerification.matches) {
    throw new Error(
      "The on-chain checkpoint does not match the API audit checkpoint"
    );
  }

  console.log(
    "\nSUCCESS: API audit checkpoint matches the blockchain record."
  );
}

main().catch((error) => {
  console.error("\nINTEGRATION FAILED:", error.message);
  process.exitCode = 1;
});
