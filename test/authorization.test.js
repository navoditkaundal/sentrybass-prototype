"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const http = require("node:http");

const { authenticate } = require("../src/middleware/authentication");

const {
  createAuthorizationMiddleware,
} = require("../src/middleware/authorization");

async function withServer(callback) {
  const app = express();

  app.use(express.json());

  const authorize = createAuthorizationMiddleware({
    trustedIps: ["127.0.0.1", "::1", "::ffff:127.0.0.1"],
    workingHours: { start: 0, end: 23 },
  });

  app.post("/sign", authenticate, authorize("crypto:sign"), (req, res) => {
    res.json({
      success: true,
      user: req.user,
      authorization: req.authorizationDecision,
    });
  });

  app.get("/audit", authenticate, authorize("audit:read"), (req, res) => {
    res.json({ success: true });
  });

  const server = http.createServer(app);

  await new Promise((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });

  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    await callback(baseUrl);
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
}

test("operator is authorized to sign data", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/sign`, {
      method: "POST",
      headers: {
        Authorization: "Bearer demo-operator-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ data: "test" }),
    });

    assert.equal(response.status, 200);

    const body = await response.json();

    assert.equal(body.user.role, "operator");
    assert.equal(body.authorization.allowed, true);
  });
});

test("analyst is denied permission to sign data", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/sign`, {
      method: "POST",
      headers: {
        Authorization: "Bearer demo-analyst-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ data: "test" }),
    });

    assert.equal(response.status, 403);

    const body = await response.json();

    assert.equal(body.error, "PERMISSION_DENIED");
  });
});

test("unauthenticated caller cannot sign data", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/sign`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ data: "test" }),
    });

    assert.equal(response.status, 401);
  });
});

test("auditor can read audit records", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/audit`, {
      headers: {
        Authorization: "Bearer demo-auditor-token",
      },
    });

    assert.equal(response.status, 200);
  });
});

test("operator cannot read audit records without permission", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/audit`, {
      headers: {
        Authorization: "Bearer demo-operator-token",
      },
    });

    assert.equal(response.status, 403);
  });
});
