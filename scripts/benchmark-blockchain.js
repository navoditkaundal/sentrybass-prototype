"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { performance } = require("node:perf_hooks");

const { createAuditLog } = require("../src/audit/audit-log");
const {
  createCheckpoint,
  verifyCheckpoint: verifyLocalCheckpoint,
} = require("../src/audit/checkpoint");
const { createRegistryService } = require("../src/blockchain/registry-service");

const SIZES = [100, 1000, 5000];
const ITERATIONS = 3;
const FIRST_SEQUENCE = 100000;

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const mean = sorted.reduce((sum, value) => sum + value, 0) / sorted.length;
  const percentile = (fraction) =>
    sorted[Math.min(sorted.length - 1, Math.ceil(fraction * sorted.length) - 1)];

  return {
    mean_ms: Number(mean.toFixed(3)),
    median_ms: Number(percentile(0.5).toFixed(3)),
    p95_ms: Number(percentile(0.95).toFixed(3)),
    min_ms: Number(sorted[0].toFixed(3)),
    max_ms: Number(sorted[sorted.length - 1].toFixed(3)),
  };
}

function buildLog(size) {
  const log = createAuditLog();

  for (let i = 0; i < size; i++) {
    log.append({
      actorId: "blockchain-benchmark",
      role: "operator",
      action: "benchmark:checkpoint",
      decision: "ALLOW",
      reason: `Synthetic record ${i + 1}`,
    });
  }

  if (!log.verify().valid) {
    throw new Error(`Synthetic audit log of size ${size} is invalid`);
  }

  return log;
}

async function main() {
  const temporaryDirectory = fs.mkdtempSync(
    path.join(os.tmpdir(), "sentrybaas-blockchain-benchmark-")
  );

  const registry = createRegistryService();
  const results = [];
  let sequence = FIRST_SEQUENCE;

  try {
    console.log("=== SentryBaaS-S Blockchain Benchmark ===");
    console.log("Node.js:", process.version);
    console.log("Platform:", `${os.platform()} ${os.release()}`);
    console.log("CPU cores:", os.cpus().length);
    console.log("Audit sizes:", SIZES.join(", "));
    console.log("Blockchain trials per size:", ITERATIONS);
    console.log("Temporary files:", temporaryDirectory);
    console.log("\nEnsure Ganache is running before continuing.\n");

    for (const size of SIZES) {
      console.log(`Benchmarking ${size} audit records...`);

      const log = buildLog(size);
      const checkpointPath = path.join(
        temporaryDirectory,
        `checkpoint-${size}.json`
      );

      const creationSamples = [];
      const localVerifySamples = [];
      const anchorSamples = [];
      const chainVerifySamples = [];

      for (let trial = 0; trial < ITERATIONS; trial++) {
        // Measure checkpoint generation.
        let start = performance.now();
        const checkpoint = createCheckpoint(log, checkpointPath);
        creationSamples.push(performance.now() - start);

        // Measure local checkpoint verification.
        start = performance.now();
        const localResult = verifyLocalCheckpoint(log, checkpointPath);
        localVerifySamples.push(performance.now() - start);

        if (!localResult.valid) {
          throw new Error(
            `Local checkpoint verification failed: ${localResult.reason}`
          );
        }

        // The registry uses the audit sequence as its on-chain key.
        // Create a unique sequence per transaction while retaining the
        // actual checkpoint hash in the registered value.
        const registeredCheckpoint = {
          sequence: sequence++,
          checkpointHash: checkpoint.checkpointHash,
        };

        // Measure submission plus transaction confirmation.
        start = performance.now();
        await registry.anchorCheckpoint(registeredCheckpoint);
        anchorSamples.push(performance.now() - start);

        // Measure the on-chain lookup and hash comparison.
        start = performance.now();
        const chainResult = await registry.verifyCheckpoint(
          registeredCheckpoint
        );
        chainVerifySamples.push(performance.now() - start);

        if (!chainResult.matches) {
          throw new Error("On-chain checkpoint verification failed");
        }
      }

      results.push({
        records: size,
        operation: "Local checkpoint creation",
        ...summarize(creationSamples),
      });

      results.push({
        records: size,
        operation: "Local checkpoint verification",
        ...summarize(localVerifySamples),
      });

      results.push({
        records: size,
        operation: "Blockchain anchor + confirmation",
        ...summarize(anchorSamples),
      });

      results.push({
        records: size,
        operation: "On-chain verification",
        ...summarize(chainVerifySamples),
      });
    }

    const outputPath = path.resolve(
      __dirname,
      "../results/blockchain-benchmark.csv"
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
    console.log(
      "\nNote: blockchain trials used unique synthetic sequence numbers."
    );
  } finally {
    fs.rmSync(temporaryDirectory, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error("\nBLOCKCHAIN BENCHMARK FAILED:", error.message);
  process.exitCode = 1;
});
