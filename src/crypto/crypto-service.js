'use strict';

const crypto = require('node:crypto');

const {
  authorizeWithRisk,
} = require('../auth/risk-engine');

function createCryptoService() {
  // Generate a fresh Ed25519 key pair for this process.
  // Prototype only: keys are not persisted across restarts.
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');

  function signData(user, data, context) {
    const authorization = authorizeWithRisk(
      user,
      'crypto:sign',
      context
    );

    if (!authorization.allowed) {
      return {
        success: false,
        error: authorization.reason,
        authorization,
      };
    }

    if (typeof data !== 'string' || data.length === 0) {
      return {
        success: false,
        error: 'INVALID_DATA',
        authorization,
      };
    }

    const signature = crypto.sign(
      null,
      Buffer.from(data, 'utf8'),
      privateKey
    );

    return {
      success: true,
      signature: signature.toString('base64'),
      authorization,
    };
  }

  function verifySignature(data, signature) {
    if (
      typeof data !== 'string' ||
      typeof signature !== 'string' ||
      data.length === 0 ||
      signature.length === 0
    ) {
      return {
        valid: false,
        error: 'INVALID_INPUT',
      };
    }

    try {
      const valid = crypto.verify(
        null,
        Buffer.from(data, 'utf8'),
        publicKey,
        Buffer.from(signature, 'base64')
      );

      return { valid };
    } catch {
      return {
        valid: false,
        error: 'INVALID_SIGNATURE',
      };
    }
  }

  function getPublicKey() {
    return publicKey.export({
      type: 'spki',
      format: 'pem',
    });
  }

  return {
    signData,
    verifySignature,
    getPublicKey,
  };
}

module.exports = {
  createCryptoService,
};
