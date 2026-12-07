"use strict";

const path = require("node:path");

const {
  createPersistentAuditLog,
} = require("../src/audit/persistent-audit-log");

const {
  createCheckpoint,
  verifyCheckpoint: verifyLocalCheckpoint,
} = require("../src/audit/checkpoint");

const { createRegistryService } = require("../src/blockchain/registry-service");

async function main() {
  const root = path.resolve(__dirname, "..");

  const auditPath = path.join(root, "data/audit/blockchain-demo.jsonl");

  const checkpointPath = path.join(root, "data/checkpoint.json");

  console.log("\n=== SentryBaaS-S Blockchain Checkpoint Demo ===\n");

  // 1. Initialize the persistent audit log.
  const auditLog = createPersistentAuditLog(auditPath);

  // 2. Add demonstration events.
  auditLog.append({
    actorId: "demo-analyst",
    role: "analyst",
    action: "data:read",
    decision: "ALLOW",
    reason: "Demonstration read request",
  });

  auditLog.append({
    actorId: "demo-analyst",
    role: "analyst",
    action: "crypto:sign",
    decision: "DENY",
    reason: "Demonstration policy denial",
  });

  const auditVerification = auditLog.verify();

  if (!auditVerification.valid) {
    throw new Error("Audit log verification failed");
  }

  console.log("1. Audit log verified");
  console.log("   Entries:", auditLog.getEntries().length);

  // 3. Generate a checkpoint from the verified audit log.
  const checkpoint = createCheckpoint(auditLog, checkpointPath);

  console.log("\n2. Local checkpoint created");
  console.log("   Sequence:", checkpoint.sequence);
  console.log("   Latest audit hash:", checkpoint.latestHash);
  console.log("   Checkpoint hash:", checkpoint.checkpointHash);

  // 4. Verify the checkpoint against the local audit log.
  const localVerification = verifyLocalCheckpoint(auditLog, checkpointPath);

  if (!localVerification.valid) {
    throw new Error(
      `Local checkpoint verification failed: ${localVerification.reason}`,
    );
  }

  console.log("\n3. Local checkpoint verification passed");

  // 5. Anchor the checkpoint on the blockchain.
  const registry = createRegistryService();

  const anchorResult = await registry.anchorCheckpoint(checkpoint);

  console.log("\n4. Blockchain anchoring result");
  console.log(JSON.stringify(anchorResult, null, 2));

  // 6. Read the checkpoint back from the blockchain.
  const blockchainVerification = await registry.verifyCheckpoint(checkpoint);

  console.log("\n5. Blockchain verification result");
  console.log(JSON.stringify(blockchainVerification, null, 2));

  if (!blockchainVerification.matches) {
    throw new Error(
      "The on-chain checkpoint does not match the local checkpoint",
    );
  }

  console.log("\nSUCCESS: Local and blockchain checkpoint hashes match.");
}

main().catch((error) => {
  console.error("\nDEMO FAILED:", error.message);
  process.exitCode = 1;
});
