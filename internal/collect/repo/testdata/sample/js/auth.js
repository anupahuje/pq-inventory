const jwt = require('jsonwebtoken');

function sign(payload, key) {
  return jwt.sign(payload, key, { algorithm: 'ES256', issuer: 'https://auth.example.com' });
}

function signShared(payload, secret) {
  return jwt.sign(payload, secret, { algorithm: 'HS256' });
}

module.exports = { sign, signShared };
