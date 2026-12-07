'use strict';

const ROLE_PERMISSIONS = Object.freeze({
  administrator: Object.freeze([
    'key:register',
    'key:read',
    'crypto:sign',
    'crypto:verify',
    'audit:read',
  ]),

  operator: Object.freeze([
    'key:register',
    'crypto:sign',
    'crypto:verify',
  ]),

  analyst: Object.freeze([
    'key:read',
    'crypto:verify',
  ]),

  auditor: Object.freeze([
    'audit:read',
  ]),
});

function authorize(user, action) {
  if (
    !user ||
    typeof user.id !== 'string' ||
    user.id.trim() === '' ||
    typeof user.role !== 'string'
  ) {
    return {
      allowed: false,
      reason: 'INVALID_IDENTITY',
      role: null,
      action: typeof action === 'string' ? action : '',
    };
  }

  if (typeof action !== 'string' || action.trim() === '') {
    return {
      allowed: false,
      reason: 'INVALID_ACTION',
      role: user.role,
      action: '',
    };
  }

  const permissions = ROLE_PERMISSIONS[user.role];

  if (!permissions) {
    return {
      allowed: false,
      reason: 'UNKNOWN_ROLE',
      role: user.role,
      action,
    };
  }

  const allowed = permissions.includes(action);

  return {
    allowed,
    reason: allowed ? 'PERMISSION_GRANTED' : 'PERMISSION_DENIED',
    role: user.role,
    action,
  };
}

module.exports = {
  ROLE_PERMISSIONS,
  authorize,
};
