"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { performance } = require("node:perf_hooks");

const {
  createPersistentAuditLog,
} = require("../src/audit/persistent-audit-log");

const SIZES = [100, 500, 1000, 5000];
const WARMUP = 5;
const ITERATIONS = 30;

function percentile(sorted, fraction) {
  const index = Math.min(
    sorted.length - 1,
    Math.ceil(fraction * sorted.length) - 1
  );
  return sorted[index];
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const mean = sorted.reduce((sum, value) => sum + value, 0) / sorted.length;

  return {
    mean_ms: Number(mean.toFixed(4)),
    median_ms: Number(percentile(sorted, 0.5).toFixed(4)),
    p95_ms: Number(percentile(sorted, 0.95).toFixed(4)),
    min_ms: Number(sorted[0].toFixed(4)),
    max_ms: Number(sorted[sorted.length - 1].toFixed(4)),
  };
}

function event(index) {
  return {
    actorId: "persistent-benchmark",
    role: "operator",
    action: "benchmark:audit",
    decision: "ALLOW",
    reason: `Synthetic audit event ${index}`,
  };
}

function createPopulatedLog(filePath, size) {
  const log = createPersistentAuditLog(filePath);

  for (let i = 0; i < size; i++) {
    log.append(event(i + 1));
  }

  const verification = log.verify();

  if (!verification.valid) {
    throw new Error(`Initial log verification failed at size ${size}`);
  }

  return log;
}

function benchmarkAppend(directory, size) {
  const filePath = path.join(directory, `append-${size}.jsonl`);
  const log = createPopulatedLog(filePath, size);
  const samples = [];

  for (let i = 0; i < WARMUP + ITERATIONS; i++) {
    const start = performance.now();
    log.append(event(size + i + 1));
    const elapsed = (performance.now() - start) * 1000;

    if (i >= WARMUP) {
      samples.push(elapsed / 1000);
    }
  }

  return summarize(samples);
}

function benchmarkReload(directory, size) {
  const filePath = path.join(directory, `reload-${size}.jsonl`);
  createPopulatedLog(filePath, size);

  const samples = [];

  for (let i = 0; i < WARMUP + ITERATIONS; i++) {
    const start = performance.now();
    const log = createPersistentAuditLog(filePath);
    const elapsed = performance.now() - start;

    if (!log.verify().valid) {
      throw new Error(`Reloaded log failed verification at size ${size}`);
    }

    if (i >= WARMUP) {
      samples.push(elapsed);
    }
  }

  return summarize(samples);
}

function benchmarkVerify(directory, size) {
  const filePath = path.join(directory, `verify-${size}.jsonl`);
  const log = createPopulatedLog(filePath, size);

  for (let i = 0; i < WARMUP; i++) {
    if (!log.verify().valid) {
      throw new Error(`Warm-up verification failed at size ${size}`);
    }
  }

  const samples = [];

  for (let i = 0; i < ITERATIONS; i++) {
    const start = performance.now();
    const result = log.verify();
    const elapsed = performance.now() - start;

    if (!result.valid) {
      throw new Error(`Persistent verification failed at size ${size}`);
    }

    samples.push(elapsed);
  }

  return summarize(samples);
}

function main() {
  const temporaryDirectory = fs.mkdtempSync(
    path.join(os.tmpdir(), "sentrybaas-persistent-benchmark-")
  );

  try {
    console.log("=== SentryBaaS-S Persistent Audit Benchmark ===");
    console.log("Node.js:", process.version);
    console.log("Platform:", `${os.platform()} ${os.release()}`);
    console.log("CPU cores:", os.cpus().length);
    console.log("Temporary directory:", temporaryDirectory);
    console.log("Warm-up operations:", WARMUP);
    console.log("Measured iterations:", ITERATIONS);

    const results = [];

    for (const size of SIZES) {
      console.log(`Benchmarking ${size} records...`);

      results.push({
        records: size,
        operation: "Persistent append",
        ...benchmarkAppend(temporaryDirectory, size),
      });

      results.push({
        records: size,
        operation: "Reload from disk",
        ...benchmarkReload(temporaryDirectory, size),
      });

      results.push({
        records: size,
        operation: "Persistent verification",
        ...benchmarkVerify(temporaryDirectory, size),
      });
    }

    const outputPath = path.resolve(
      __dirname,
      "../results/persistent-audit-benchmark.csv"
    );

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });

    const columns = [
      "records",
      "operation",
      "mean_ms",
      "median_ms",
      "p95_ms",
      "min_ms",
      "max_ms",
    ];

    const csv = [
      columns.join(","),
      ...results.map((row) =>
        columns.map((column) => JSON.stringify(row[column])).join(",")
      ),
    ].join("\n") + "\n";

    fs.writeFileSync(outputPath, csv, "utf8");

    console.log("\nResults:");
    console.table(results);
    console.log("\nCSV saved to:", outputPath);
  } finally {
    fs.rmSync(temporaryDirectory, { recursive: true, force: true });
    console.log("\nTemporary benchmark files cleaned up.");
  }
}

main();
