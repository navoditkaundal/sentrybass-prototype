'use strict';

const DEMO_IDENTITIES = Object.freeze({
  'demo-admin-token': Object.freeze({
    id: 'admin-01',
    role: 'administrator',
  }),

  'demo-operator-token': Object.freeze({
    id: 'operator-01',
    role: 'operator',
  }),

  'demo-analyst-token': Object.freeze({
    id: 'analyst-01',
    role: 'analyst',
  }),

  'demo-auditor-token': Object.freeze({
    id: 'auditor-01',
    role: 'auditor',
  }),
});

function authenticate(req, res, next) {
  const authorization = req.get('authorization');

  if (
    typeof authorization !== 'string' ||
    !authorization.startsWith('Bearer ')
  ) {
    return res.status(401).json({
      error: 'AUTHENTICATION_REQUIRED',
      message: 'Provide a valid Bearer token.',
    });
  }

  const token = authorization.slice('Bearer '.length).trim();
  const identity = DEMO_IDENTITIES[token];

  if (!identity) {
    return res.status(401).json({
      error: 'INVALID_TOKEN',
      message: 'The supplied token is invalid.',
    });
  }

  // Assign identity from the server-side token map.
  // Never trust a role supplied in the request body.
  req.user = {
    id: identity.id,
    role: identity.role,
  };

  return next();
}

module.exports = {
  authenticate,
};
