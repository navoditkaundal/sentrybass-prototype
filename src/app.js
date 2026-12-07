"use strict";

const express = require("express");
const path = require("node:path");

const { authenticate } = require("./middleware/authentication");

const { createAuthorizationMiddleware } = require("./middleware/authorization");

const { createCryptoService } = require("./crypto/crypto-service");

const { createPersistentAuditLog } = require("./audit/persistent-audit-log");

const app = express();

app.disable("x-powered-by");
app.use(express.json({ limit: "16kb" }));

// Initialize application services.
const auditLog = createPersistentAuditLog(
  path.resolve(__dirname, "../data/audit/api-audit.jsonl"),
);

const cryptoService = createCryptoService();

const authorize = createAuthorizationMiddleware({
  trustedIps: ["127.0.0.1", "::1", "::ffff:127.0.0.1"],
  workingHours: {
    start: 0,
    end: 23,
  },
});

// Record security decisions in the persistent audit log.
function recordAudit(req, action, decision, reason) {
  try {
    auditLog.append({
      actorId: req.user ? req.user.id : "anonymous",
      role: req.user ? req.user.role : "anonymous",
      action,
      decision,
      reason,
    });
  } catch (error) {
    console.error("Audit persistence failed:", error.message);
    throw error;
  }
}

// Log authorization failures.
function auditAuthorizationFailure(action) {
  return (req, res, next) => {
    const originalJson = res.json.bind(res);

    res.json = (body) => {
      if (res.statusCode >= 400 && req.user) {
        try {
          recordAudit(req, action, "DENY", body.error || "REQUEST_DENIED");
        } catch {
          // Do not conceal the original response.
        }
      }

      return originalJson(body);
    };

    next();
  };
}

// Public health endpoint.
app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    service: "SentryBaaS-S",
  });
});

// Return the public verification key.
app.get(
  "/api/crypto/public-key",
  authenticate,
  authorize("crypto:verify"),
  auditAuthorizationFailure("crypto:verify"),
  (req, res) => {
    recordAudit(req, "crypto:verify", "ALLOW", "PUBLIC_KEY_REQUEST");

    res.json({
      publicKey: cryptoService.getPublicKey(),
    });
  },
);

// Sign data after authentication, RBAC, and risk checks.
app.post(
  "/api/crypto/sign",
  authenticate,
  authorize("crypto:sign"),
  auditAuthorizationFailure("crypto:sign"),
  (req, res) => {
    const { data } = req.body || {};

    if (typeof data !== "string" || data.length === 0) {
      recordAudit(req, "crypto:sign", "DENY", "INVALID_DATA");

      return res.status(400).json({
        error: "INVALID_DATA",
      });
    }

    const result = cryptoService.signData(req.user, data, {
      sourceIp: req.socket.remoteAddress,
      trustedIps: ["127.0.0.1", "::1", "::ffff:127.0.0.1"],
      hour: new Date().getHours(),
      workingHours: {
        start: 0,
        end: 23,
      },
      recentFailedAttempts: 0,
    });

    if (!result.success) {
      recordAudit(req, "crypto:sign", "DENY", result.error);

      return res.status(403).json({
        error: result.error,
      });
    }

    recordAudit(req, "crypto:sign", "ALLOW", "SIGNATURE_CREATED");

    return res.json({
      success: true,
      signature: result.signature,
    });
  },
);

// Verify a signature.
app.post(
  "/api/crypto/verify",
  authenticate,
  authorize("crypto:verify"),
  auditAuthorizationFailure("crypto:verify"),
  (req, res) => {
    const { data, signature } = req.body || {};

    const result = cryptoService.verifySignature(data, signature);

    recordAudit(
      req,
      "crypto:verify",
      result.valid ? "ALLOW" : "DENY",
      result.valid ? "SIGNATURE_VALID" : result.error || "SIGNATURE_INVALID",
    );

    return res.json(result);
  },
);

// Read the audit log.
// Read the audit log with optional pagination.
// The complete persistent log is verified before any records are returned.
app.get(
  "/api/audit",
  authenticate,
  authorize("audit:read"),
  auditAuthorizationFailure("audit:read"),
  (req, res) => {
    const verification = auditLog.verify();

    if (!verification.valid) {
      return res.status(500).json({
        error: "AUDIT_INTEGRITY_FAILURE",
        details: verification.reason,
      });
    }

    const parseParameter = (value, defaultValue) => {
      if (value === undefined) {
        return defaultValue;
      }

      if (!/^\d+$/.test(value)) {
        return null;
      }

      const parsed = Number(value);

      if (!Number.isSafeInteger(parsed)) {
        return null;
      }

      return parsed;
    };

    const limit = parseParameter(req.query.limit, 100);
    const offset = parseParameter(req.query.offset, 0);

    if (limit === null || offset === null || limit < 1 || limit > 500) {
      return res.status(400).json({
        error: "INVALID_PAGINATION",
        message: "limit must be 1-500; offset must be a non-negative integer",
      });
    }

    const entries = auditLog.getEntries();
    const page = entries.slice(offset, offset + limit);

    return res.json({
      integrity: verification,
      pagination: {
        totalRecords: entries.length,
        limit,
        offset,
        returnedRecords: page.length,
        hasMore: offset + page.length < entries.length,
      },
      entries: page,
    });
  },
);

// Handle malformed JSON.
app.use((error, req, res, next) => {
  if (error instanceof SyntaxError && error.status === 400) {
    return res.status(400).json({
      error: "INVALID_JSON",
    });
  }

  return next(error);
});

// Handle unknown routes.
app.use((req, res) => {
  res.status(404).json({
    error: "NOT_FOUND",
  });
});

module.exports = {
  app,
  auditLog,
};
