"use strict";

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { performance } = require("node:perf_hooks");
const { createAuditLog } = require("../src/audit/audit-log");

const SIZES = [100, 500, 1000, 5000, 10000];
const WARMUP = 5;
const ITERATIONS = 30;

function percentile(sorted, fraction) {
  const index = Math.min(
    sorted.length - 1,
    Math.ceil(fraction * sorted.length) - 1
  );
  return sorted[index];
}

function buildLog(size) {
  const log = createAuditLog();

  for (let i = 0; i < size; i++) {
    log.append({
      actorId: "scaling-benchmark",
      role: "operator",
      action: "benchmark:verify",
      decision: "ALLOW",
      reason: `Synthetic record ${i + 1}`,
    });
  }

  const verification = log.verify();

  if (!verification.valid) {
    throw new Error(`Generated log of size ${size} is invalid`);
  }

  return log;
}

function benchmarkSize(size) {
  const log = buildLog(size);

  for (let i = 0; i < WARMUP; i++) {
    if (!log.verify().valid) {
      throw new Error("Warm-up verification failed");
    }
  }

  const samples = [];

  for (let i = 0; i < ITERATIONS; i++) {
    const start = performance.now();
    const result = log.verify();
    const elapsedMs = performance.now() - start;

    if (!result.valid) {
      throw new Error(`Verification failed for ${size} records`);
    }

    samples.push(elapsedMs * 1000);
  }

  samples.sort((a, b) => a - b);

  const mean =
    samples.reduce((sum, value) => sum + value, 0) /
    samples.length;

  return {
    records: size,
    iterations: ITERATIONS,
    mean_ms: Number((mean / 1000).toFixed(4)),
    median_ms: Number((percentile(samples, 0.5) / 1000).toFixed(4)),
    p95_ms: Number((percentile(samples, 0.95) / 1000).toFixed(4)),
    min_ms: Number((samples[0] / 1000).toFixed(4)),
    max_ms: Number((samples[samples.length - 1] / 1000).toFixed(4)),
  };
}

function main() {
  console.log("=== SentryBaaS-S Audit Scaling Benchmark ===");
  console.log("Node.js:", process.version);
  console.log("Platform:", `${os.platform()} ${os.release()}`);
  console.log("CPU cores:", os.cpus().length);
  console.log("Warm-up verifications:", WARMUP);
  console.log("Measured verifications per size:", ITERATIONS);

  const results = SIZES.map((size) => {
    console.log(`Benchmarking ${size} records...`);
    return benchmarkSize(size);
  });

  const outputPath = path.resolve(
    __dirname,
    "../results/audit-scaling.csv"
  );

  fs.mkdirSync(path.dirname(outputPath), { recursive: true });

  const columns = [
    "records",
    "iterations",
    "mean_ms",
    "median_ms",
    "p95_ms",
    "min_ms",
    "max_ms",
  ];

  const csv = [
    columns.join(","),
    ...results.map((row) =>
      columns.map((column) => row[column]).join(",")
    ),
  ].join("\n") + "\n";

  fs.writeFileSync(outputPath, csv, "utf8");

  console.log("\nResults:");
  console.table(results);
  console.log("\nCSV saved to:", outputPath);
}

main();
