const crypto = require('crypto');
const forge = require('node-forge');
const { secp256k1 } = require('@noble/curves/secp256k1');
const { bls12_381 } = require('@noble/curves/bls12-381');

function rsaPair() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
}

function ecPair(cb) {
  crypto.generateKeyPair('ec', { namedCurve: 'prime256v1' }, cb);
}

const ecdh = crypto.createECDH('secp256k1');

const tlsOptions = { ecdhCurve: 'X25519:P-256' };

function forgePair() {
  return forge.pki.rsa.generateKeyPair({ bits: 4096, e: 0x10001 });
}

module.exports = { rsaPair, ecPair, ecdh, tlsOptions, forgePair, secp256k1, bls12_381 };
