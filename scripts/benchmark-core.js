"use strict";

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { performance } = require("node:perf_hooks");

const { authorize } = require("../src/auth/rbac");
const {
  calculateRisk,
  authorizeWithRisk,
} = require("../src/auth/risk-engine");
const { createCryptoService } = require("../src/crypto/crypto-service");
const { createAuditLog } = require("../src/audit/audit-log");

const WARMUP = 100;
const ITERATIONS = 1000;

function percentile(sorted, fraction) {
  const index = Math.min(
    sorted.length - 1,
    Math.ceil(fraction * sorted.length) - 1
  );
  return sorted[index];
}

function measure(name, operation, iterations = ITERATIONS) {
  for (let i = 0; i < WARMUP; i++) {
    operation(i);
  }

  const samples = [];

  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    operation(i);
    samples.push((performance.now() - start) * 1000);
  }

  samples.sort((a, b) => a - b);

  const mean =
    samples.reduce((sum, value) => sum + value, 0) / samples.length;

  return {
    operation: name,
    iterations,
    mean_us: Number(mean.toFixed(3)),
    median_us: Number(percentile(samples, 0.5).toFixed(3)),
    p95_us: Number(percentile(samples, 0.95).toFixed(3)),
    min_us: Number(samples[0].toFixed(3)),
    max_us: Number(samples[samples.length - 1].toFixed(3)),
  };
}

function main() {
  console.log("=== SentryBaaS-S Core Performance Benchmark ===");

  const crypto = createCryptoService();
  const audit = createAuditLog();

  const operator = {
    id: "benchmark-operator",
    role: "operator",
  };

  const trustedContext = {
    sourceIp: "127.0.0.1",
    trustedIps: ["127.0.0.1"],
    hour: 12,
    workingHours: { start: 9, end: 18 },
    recentFailedAttempts: 0,
  };

  const message = "SentryBaaS-S performance benchmark";
  const signed = crypto.signData(operator, message, trustedContext);

  if (!signed.success) {
    throw new Error(`Could not prepare signing benchmark: ${signed.error}`);
  }

  const results = [];

  results.push(
    measure("RBAC authorization", () => {
      if (!authorize(operator, "crypto:sign").allowed) {
        throw new Error("RBAC unexpectedly denied operator");
      }
    })
  );

  results.push(
    measure("Risk calculation", () => {
      const risk = calculateRisk(trustedContext);
      if (risk.level !== "NORMAL") {
        throw new Error(`Unexpected risk level: ${risk.level}`);
      }
    })
  );

  results.push(
    measure("Risk-aware authorization", () => {
      const decision = authorizeWithRisk(
        operator,
        "crypto:sign",
        trustedContext
      );
      if (!decision.allowed) {
        throw new Error(`Authorization denied: ${decision.reason}`);
      }
    })
  );

  results.push(
    measure("Ed25519 signing", (i) => {
      const result = crypto.signData(
        operator,
        `${message}-${i}`,
        trustedContext
      );
      if (!result.success) {
        throw new Error(`Signing failed: ${result.error}`);
      }
    })
  );

  results.push(
    measure("Ed25519 signature verification", () => {
      const result = crypto.verifySignature(message, signed.signature);
      if (!result.valid) {
        throw new Error("Signature verification failed");
      }
    })
  );

  results.push(
    measure("In-memory audit append", (i) => {
      audit.append({
        actorId: "benchmark-operator",
        role: "operator",
        action: "benchmark:operation",
        decision: "ALLOW",
        reason: `Iteration ${i}`,
      });
    })
  );

  results.push(
    measure(
      "Audit-chain verification (~1100 records)",
      () => {
        const result = audit.verify();
        if (!result.valid) {
          throw new Error("Audit-chain verification failed");
        }
      },
      100
    )
  );

  const outputPath = path.resolve(
    __dirname,
    "../results/core-benchmark.csv"
  );

  fs.mkdirSync(path.dirname(outputPath), { recursive: true });

  const columns = [
    "operation",
    "iterations",
    "mean_us",
    "median_us",
    "p95_us",
    "min_us",
    "max_us",
  ];

  const csv = [
    columns.join(","),
    ...results.map((row) =>
      columns.map((column) => JSON.stringify(row[column] ?? "")).join(",")
    ),
  ].join("\n") + "\n";

  fs.writeFileSync(outputPath, csv, "utf8");

  console.log("\nEnvironment:");
  console.log("Node.js:", process.version);
  console.log("Platform:", `${os.platform()} ${os.release()}`);
  console.log("Architecture:", os.arch());
  console.log("CPU cores:", os.cpus().length);
  console.log("Warm-up iterations per operation:", WARMUP);
  console.log("Measured iterations:", ITERATIONS);

  console.log("\nResults:");
  console.table(results);
  console.log("\nCSV saved to:", outputPath);
}

main();
