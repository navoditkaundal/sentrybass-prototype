'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');

const { createPersistentAuditLog } = require('../src/audit/persistent-audit-log');

const source = path.resolve('data/audit/api-audit.jsonl');
const output = path.resolve('results/audit-scaling/api-audit-scaling.csv');

if (!fs.existsSync(source)) {
  throw new Error(`Audit log not found: ${source}`);
}

const sourceRecords = fs.readFileSync(source, 'utf8')
  .split('\n')
  .filter(line => line.trim())
  .map(line => JSON.parse(line));

const sizes = [...new Set([
  100,
  500,
  1000,
  2000,
  sourceRecords.length
])].filter(n => n <= sourceRecords.length).sort((a, b) => a - b);

const trials = 15;
const rows = [];

function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(p * sorted.length) - 1];
}

function measure(fn) {
  const samples = [];
  for (let i = 0; i < trials + 3; i++) {
    const start = performance.now();
    const result = fn();
    const elapsed = performance.now() - start;

    if (!result.valid) {
      throw new Error(`Integrity verification failed: ${result.reason}`);
    }

    if (i >= 3) samples.push(elapsed);
  }

  return {
    median: percentile(samples, 0.50),
    p95: percentile(samples, 0.95),
    mean: samples.reduce((sum, n) => sum + n, 0) / samples.length,
  };
}

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentrybaas-audit-scale-'));

try {
  for (const size of sizes) {
    const file = path.join(tempDir, `audit-${size}.jsonl`);
    const selected = sourceRecords.slice(0, size);

    fs.writeFileSync(
      file,
      selected.map(record => JSON.stringify(record)).join('\n') + '\n',
      'utf8'
    );

    const auditLog = createPersistentAuditLog(file);
    const result = measure(() => auditLog.verify());

    rows.push({
      records: size,
      median_ms: result.median.toFixed(3),
      mean_ms: result.mean.toFixed(3),
      p95_ms: result.p95.toFixed(3),
    });

    console.log(
      `${size} records: median ${result.median.toFixed(3)} ms, ` +
      `mean ${result.mean.toFixed(3)} ms, p95 ${result.p95.toFixed(3)} ms`
    );
  }

  fs.writeFileSync(
    output,
    'records,median_ms,mean_ms,p95_ms\n' +
      rows.map(row =>
        `${row.records},${row.median_ms},${row.mean_ms},${row.p95_ms}`
      ).join('\n') + '\n',
    'utf8'
  );

  console.log(`\nResults saved to: ${output}`);
} finally {
  fs.rmSync(tempDir, { recursive: true, force: true });
}
