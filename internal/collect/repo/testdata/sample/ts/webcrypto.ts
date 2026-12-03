import { SignJWT } from 'jose';

export async function signingKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}

export async function wrappingKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function token(key: CryptoKey): Promise<string> {
  return new SignJWT({ sub: 'user-1' }).setProtectedHeader({ alg: 'EdDSA' }).sign(key);
}
