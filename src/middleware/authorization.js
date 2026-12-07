'use strict';

const {
  authorizeWithRisk,
} = require('../auth/risk-engine');

function createAuthorizationMiddleware(options = {}) {
  const trustedIps = options.trustedIps || ['127.0.0.1', '::1'];

  const workingHours = options.workingHours || {
    start: 9,
    end: 18,
  };

  // Prototype default. Replace with a persistent, identity-aware
  // failure tracker before using this in a real deployment.
  const recentFailedAttempts = options.recentFailedAttempts || (() => 0);

  return function authorizeRequest(action) {
    if (typeof action !== 'string' || action.trim() === '') {
      throw new TypeError('A valid action is required');
    }

    return function authorizationMiddleware(req, res, next) {
      if (!req.user) {
        return res.status(401).json({
          error: 'AUTHENTICATION_REQUIRED',
        });
      }

      // Use the socket peer address, not a client-provided sourceIp.
      // Reverse-proxy deployments need explicit trusted-proxy handling.
      const sourceIp = req.socket.remoteAddress;

      const context = {
        sourceIp,
        trustedIps,
        hour: new Date().getHours(),
        workingHours,
        recentFailedAttempts: recentFailedAttempts(req.user.id),
      };

      const decision = authorizeWithRisk(
        req.user,
        action,
        context
      );

      req.authorizationDecision = decision;

      if (!decision.allowed) {
        return res.status(403).json({
          error: decision.reason,
          decision: decision.decision,
          risk: decision.risk,
        });
      }

      return next();
    };
  };
}

module.exports = {
  createAuthorizationMiddleware,
};
