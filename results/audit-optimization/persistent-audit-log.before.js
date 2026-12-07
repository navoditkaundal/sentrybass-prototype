'use strict';

const fs = require('node:fs');
const path = require('node:path');

const {
  createAuditLog,
} = require('./audit-log');

function createPersistentAuditLog(filePath) {
  if (typeof filePath !== 'string' || filePath.trim() === '') {
    throw new TypeError('A valid audit log path is required');
  }

  const absolutePath = path.resolve(filePath);

  fs.mkdirSync(path.dirname(absolutePath), { recursive: true });

  let records = [];

  if (fs.existsSync(absolutePath)) {
    const content = fs.readFileSync(absolutePath, 'utf8');

    try {
      records = content
        .split('\n')
        .filter((line) => line.trim() !== '')
        .map((line) => JSON.parse(line));
    } catch {
      throw new Error('Audit log contains invalid JSON');
    }
  }

  // Load records without regenerating their timestamps or hashes.
  // Reject an invalid chain instead of silently accepting it.
  const log = createAuditLog(records);
  const integrity = log.verify();

  if (!integrity.valid) {
    throw new Error(
      `Audit integrity failure: ${integrity.reason} at index ${integrity.invalidIndex}`
    );
  }

  function append(event) {
    const record = log.append(event);

    try {
      fs.appendFileSync(
        absolutePath,
        `${JSON.stringify(record)}\n`,
        { encoding: 'utf8', flag: 'a' }
      );
    } catch (error) {
      // Keep memory and disk consistent if persistence fails.
      // Rebuild the in-memory log from the records that were
      // successfully present on disk before this append.
      const diskContent = fs.readFileSync(absolutePath, 'utf8');
      const persistedRecords = diskContent
        .split('\n')
        .filter((line) => line.trim() !== '')
        .map((line) => JSON.parse(line));

      throw new Error(`Could not persist audit record: ${error.message}`);
    }

    return record;
  }

  function getEntries() {
    return log.getEntries();
  }

  function verify() {
    const memoryResult = log.verify();

    if (!memoryResult.valid) {
      return memoryResult;
    }

    try {
      const content = fs.readFileSync(absolutePath, 'utf8');
      const diskRecords = content
        .split('\n')
        .filter((line) => line.trim() !== '')
        .map((line) => JSON.parse(line));

      const diskLog = createAuditLog(diskRecords);
      const diskResult = diskLog.verify();

      if (!diskResult.valid) {
        return {
          ...diskResult,
          reason: `PERSISTED_${diskResult.reason}`,
        };
      }

      if (
        JSON.stringify(diskRecords) !==
        JSON.stringify(log.getEntries())
      ) {
        return {
          valid: false,
          reason: 'MEMORY_DISK_MISMATCH',
        };
      }

      return {
        valid: true,
        entriesVerified: diskRecords.length,
      };
    } catch {
      return {
        valid: false,
        reason: 'PERSISTED_LOG_READ_FAILURE',
      };
    }
  }

  return {
    append,
    getEntries,
    verify,
    filePath: absolutePath,
  };
}

module.exports = {
  createPersistentAuditLog,
};
