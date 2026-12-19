/** Fixed-length byte forms of keys, for storage and transport. Private forms must be sealed first. */

import { bigIntToBytes, bitLength, bytesToBigInt } from './bigint.js';
import { concatBytes } from './bytes.js';
import { type EccKeyPair, P256_SCALAR_SIZE, eccKeyPair } from './p256.js';
import {
  RSA_BITS,
  RSA_BLOCK_SIZE,
  type RsaPrivateKey,
  type RsaPublicKey,
  rsaKeyFromPrimes,
} from './rsa.js';

const PRIME_SIZE = RSA_BLOCK_SIZE / 2;

/** The modulus only. The exponent is always 65537. */
export function encodeRsaPublicKey(key: RsaPublicKey): Uint8Array {
  return bigIntToBytes(key.n, RSA_BLOCK_SIZE);
}

export function decodeRsaPublicKey(bytes: Uint8Array): RsaPublicKey {
  const n = bytesToBigInt(bytes);
  if (bytes.length !== RSA_BLOCK_SIZE || bitLength(n) !== RSA_BITS || (n & 1n) === 0n) {
    throw new Error('Invalid RSA public key');
  }
  return { n, e: 65537n };
}

/** The two primes. Everything else is derived from them. */
export function encodeRsaPrivateKey(key: RsaPrivateKey): Uint8Array {
  return concatBytes(bigIntToBytes(key.p, PRIME_SIZE), bigIntToBytes(key.q, PRIME_SIZE));
}

export function decodeRsaPrivateKey(bytes: Uint8Array): RsaPrivateKey {
  const p = bytesToBigInt(bytes.subarray(0, PRIME_SIZE));
  const q = bytesToBigInt(bytes.subarray(PRIME_SIZE));
  if (bytes.length !== RSA_BLOCK_SIZE || p === q || bitLength(p * q) !== RSA_BITS) {
    throw new Error('Invalid RSA private key');
  }
  return rsaKeyFromPrimes(p, q);
}

// ECC public keys use encodePoint and decodePoint.

export function encodeEccPrivateKey(key: EccKeyPair): Uint8Array {
  return bigIntToBytes(key.privateKey, P256_SCALAR_SIZE);
}

export function decodeEccPrivateKey(bytes: Uint8Array): EccKeyPair {
  if (bytes.length !== P256_SCALAR_SIZE) throw new Error('Invalid ECC private key');
  return eccKeyPair(bytesToBigInt(bytes));
}
