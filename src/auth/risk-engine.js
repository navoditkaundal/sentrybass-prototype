'use strict';

const { authorize } = require('./rbac');

const RISK_WEIGHTS = Object.freeze({
  unfamiliarIp: 30,
  unusualTime: 15,
  repeatedFailures: 35,
});

const RISK_THRESHOLDS = Object.freeze({
  normal: 30,
  restricted: 60,
});

const RESTRICTED_ACTIONS = new Set([
  'key:read',
  'crypto:verify',
  'audit:read',
]);

/**
 * Calculate a transparent, rule-based risk score.
 *
 * Expected context:
 * {
 *   sourceIp: string,
 *   trustedIps: string[],
 *   hour: integer from 0 to 23,
 *   workingHours: { start: integer, end: integer },
 *   recentFailedAttempts: non-negative integer
 * }
 *
 * The context is assumed to have been collected by a trusted
 * application layer. It must not be accepted directly from an
 * untrusted client without validation.
 */
function calculateRisk(context = {}) {
  let score = 0;
  const factors = [];

  const trustedIps = Array.isArray(context.trustedIps)
    ? context.trustedIps
    : [];

  if (
    typeof context.sourceIp !== 'string' ||
    !trustedIps.includes(context.sourceIp)
  ) {
    score += RISK_WEIGHTS.unfamiliarIp;
    factors.push('UNFAMILIAR_IP');
  }

  const hour = context.hour;
  const workingHours = context.workingHours;

  const validTime =
    Number.isInteger(hour) &&
    hour >= 0 &&
    hour <= 23 &&
    workingHours &&
    Number.isInteger(workingHours.start) &&
    Number.isInteger(workingHours.end) &&
    workingHours.start >= 0 &&
    workingHours.start <= 23 &&
    workingHours.end >= 0 &&
    workingHours.end <= 23;

  if (!validTime) {
    return {
      score: 100,
      factors: [...factors, 'INVALID_CONTEXT'],
      level: 'HIGH',
    };
  }

  const withinWorkingHours =
    workingHours.start <= workingHours.end
      ? hour >= workingHours.start && hour < workingHours.end
      : hour >= workingHours.start || hour < workingHours.end;

  if (!withinWorkingHours) {
    score += RISK_WEIGHTS.unusualTime;
    factors.push('UNUSUAL_TIME');
  }

  const failures = context.recentFailedAttempts;

  if (!Number.isInteger(failures) || failures < 0) {
    return {
      score: 100,
      factors: [...factors, 'INVALID_CONTEXT'],
      level: 'HIGH',
    };
  }

  if (failures >= 3) {
    score += RISK_WEIGHTS.repeatedFailures;
    factors.push('REPEATED_FAILURES');
  }

  score = Math.min(100, score);

  return {
    score,
    factors,
    level:
      score < RISK_THRESHOLDS.normal
        ? 'NORMAL'
        : score < RISK_THRESHOLDS.restricted
          ? 'RESTRICTED'
          : 'HIGH',
  };
}

/**
 * Evaluate RBAC and contextual risk together.
 *
 * High risk denies access.
 * Restricted risk permits only explicitly restricted actions,
 * provided the user's role already allows the action.
 */
function authorizeWithRisk(user, action, context) {
  const baseline = authorize(user, action);

  if (!baseline.allowed) {
    return {
      allowed: false,
      decision: 'DENY',
      reason: baseline.reason,
      role: baseline.role,
      action: baseline.action,
      risk: null,
    };
  }

  const risk = calculateRisk(context);

  if (risk.level === 'HIGH') {
    return {
      allowed: false,
      decision: 'DENY',
      reason: 'HIGH_RISK',
      role: baseline.role,
      action: baseline.action,
      risk,
    };
  }

  if (
    risk.level === 'RESTRICTED' &&
    !RESTRICTED_ACTIONS.has(action)
  ) {
    return {
      allowed: false,
      decision: 'DENY',
      reason: 'RESTRICTED_ACTION',
      role: baseline.role,
      action: baseline.action,
      risk,
    };
  }

  return {
    allowed: true,
    decision: risk.level === 'RESTRICTED' ? 'RESTRICT' : 'ALLOW',
    reason:
      risk.level === 'RESTRICTED'
        ? 'RESTRICTED_ACCESS'
        : 'PERMISSION_GRANTED',
    role: baseline.role,
    action: baseline.action,
    risk,
  };
}

module.exports = {
  RISK_WEIGHTS,
  RISK_THRESHOLDS,
  RESTRICTED_ACTIONS,
  calculateRisk,
  authorizeWithRisk,
};
