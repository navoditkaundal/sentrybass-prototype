'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const http = require('node:http');

const {
  authenticate,
} = require('../src/middleware/authentication');

async function withServer(callback) {
  const app = express();

  app.use(express.json());

  app.get('/protected', authenticate, (req, res) => {
    res.json({ user: req.user });
  });

  const server = http.createServer(app);

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    await callback(baseUrl);
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
}

test('valid administrator token assigns the server-side identity', async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/protected`, {
      headers: {
        Authorization: 'Bearer demo-admin-token',
      },
    });

    assert.equal(response.status, 200);

    const body = await response.json();

    assert.deepEqual(body.user, {
      id: 'admin-01',
      role: 'administrator',
    });
  });
});

test('missing token is rejected', async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/protected`);

    assert.equal(response.status, 401);
    assert.equal(
      (await response.json()).error,
      'AUTHENTICATION_REQUIRED'
    );
  });
});

test('invalid token is rejected', async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/protected`, {
      headers: {
        Authorization: 'Bearer invalid-token',
      },
    });

    assert.equal(response.status, 401);
    assert.equal(
      (await response.json()).error,
      'INVALID_TOKEN'
    );
  });
});

test('client cannot change identity by supplying a role in JSON', async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/protected`, {
      method: 'GET',
      headers: {
        Authorization: 'Bearer demo-analyst-token',
        'Content-Type': 'application/json',
      },
    });

    assert.equal(response.status, 200);

    const body = await response.json();

    assert.equal(body.user.id, 'analyst-01');
    assert.equal(body.user.role, 'analyst');
  });
});
