'use strict';

const { app } = require('../src/app');

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 3000);

const server = app.listen(PORT, HOST, () => {
  console.log(`SentryBaaS-S API listening on http://${HOST}:${PORT}`);
});

function shutdown() {
  server.close(() => {
    console.log('SentryBaaS-S API stopped.');
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
