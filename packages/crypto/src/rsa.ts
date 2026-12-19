/** RSA-2048 with OAEP, SHA-256 and MGF1-SHA-256 (RFC 8017, section 7.1). */

import {
  bigIntToBytes,
  bitLength,
  bytesToBigInt,
  mod,
  modInv,
  modPow,
  randomInRange,
  randomPrime,
} from './bigint.js';
import { concatBytes } from './bytes.js';
import { randomBytes } from './random.js';
import { SHA256_OUTPUT_SIZE, sha256 } from './sha256.js';

export const RSA_BITS = 2048;
export const RSA_BLOCK_SIZE = RSA_BITS / 8;
/** The most plaintext one block can hold: 190 bytes. */
export const RSA_MAX_MESSAGE = RSA_BLOCK_SIZE - 2 * SHA256_OUTPUT_SIZE - 2;
const PUBLIC_EXPONENT = 65537n;

export interface RsaPublicKey {
  n: bigint;
  e: bigint;
}

export interface RsaPrivateKey extends RsaPublicKey {
  d: bigint;
  p: bigint;
  q: bigint;
  /** d mod (p - 1), d mod (q - 1) and q^-1 mod p, for the Chinese Remainder Theorem. */
  dP: bigint;
  dQ: bigint;
  qInv: bigint;
}

/** Derives every private value from the two primes. */
export function rsaKeyFromPrimes(p: bigint, q: bigint, e = PUBLIC_EXPONENT): RsaPrivateKey {
  const d = modInv(e, (p - 1n) * (q - 1n));
  return { n: p * q, e, d, p, q, dP: d % (p - 1n), dQ: d % (q - 1n), qInv: modInv(q, p) };
}

export function rsaPublicKey({ n, e }: RsaPublicKey): RsaPublicKey {
  return { n, e };
}

export function generateRsaKey(bits = RSA_BITS): RsaPrivateKey {
  const half = bits / 2;
  for (;;) {
    const p = randomPrime(half);
    const q = randomPrime(half);
    // Primes that are too close make n easy to factor (FIPS 186-5, appendix A.1.3).
    const gap = p > q ? p - q : q - p;
    if (gap <= 1n << BigInt(half - 100)) continue;
    // e is prime, so it is invertible unless it divides p - 1 or q - 1.
    if ((p - 1n) % PUBLIC_EXPONENT === 0n || (q - 1n) % PUBLIC_EXPONENT === 0n) continue;
    return rsaKeyFromPrimes(p, q);
  }
}

export function rsaPublicOperation(key: RsaPublicKey, m: bigint): bigint {
  if (m < 0n || m >= key.n) throw new Error('RSA input out of range');
  return modPow(m, key.e, key.n);
}

/**
 * c^d mod n using the CRT, about four times faster than a direct power.
 *
 * The input is blinded with a fresh random factor, so timing does not depend on a ciphertext the
 * attacker chose. The result is checked, because one faulty CRT result would reveal a prime.
 */
export function rsaPrivateOperation(key: RsaPrivateKey, c: bigint): bigint {
  const { n, e, p, q, dP, dQ, qInv } = key;
  if (c < 0n || c >= n) throw new Error('RSA input out of range');
  const r = randomInRange(2n, n);
  const blinded = (c * modPow(r, e, n)) % n;

  const mp = modPow(blinded, dP, p);
  const mq = modPow(blinded, dQ, q);
  const m = mq + q * mod((mp - mq) * qInv, p);

  if (modPow(m, e, n) !== blinded) throw new Error('RSA computation failed');
  return (m * modInv(r, n)) % n;
}

export interface OaepHash {
  hash: (data: Uint8Array) => Uint8Array;
  size: number;
}
const SHA256: OaepHash = { hash: sha256, size: SHA256_OUTPUT_SIZE };
const EMPTY: Uint8Array = new Uint8Array();

function mgf1(seed: Uint8Array, length: number, { hash, size }: OaepHash): Uint8Array {
  const out = new Uint8Array(Math.ceil(length / size) * size);
  const input = concatBytes(seed, new Uint8Array(4));
  const counter = new DataView(input.buffer, seed.length);
  for (let i = 0; i * size < length; i++) {
    counter.setUint32(0, i);
    out.set(hash(input), i * size);
  }
  return out.subarray(0, length);
}

function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  return a.map((byte, i) => byte ^ b[i]);
}

/** Exposed with a chosen seed and hash so tests can use published vectors. */
export function oaepEncode(
  message: Uint8Array,
  k: number,
  seed: Uint8Array,
  label = EMPTY,
  hash = SHA256,
): Uint8Array {
  const maxLength = k - 2 * hash.size - 2;
  if (message.length > maxLength) throw new Error('Message too long for one RSA block');
  // DB = hash(label) || zeros || 0x01 || message
  const db = new Uint8Array(k - hash.size - 1);
  db.set(hash.hash(label));
  db[db.length - message.length - 1] = 1;
  db.set(message, db.length - message.length);
  const maskedDb = xor(db, mgf1(seed, db.length, hash));
  const maskedSeed = xor(seed, mgf1(maskedDb, hash.size, hash));
  return concatBytes(Uint8Array.of(0), maskedSeed, maskedDb);
}

/**
 * Every failure gives the same error after the same work. A caller who could tell them apart could
 * decrypt messages (Manger's attack).
 */
export function oaepDecode(encoded: Uint8Array, label = EMPTY, hash = SHA256): Uint8Array {
  const maskedSeed = encoded.subarray(1, 1 + hash.size);
  const maskedDb = encoded.subarray(1 + hash.size);
  const seed = xor(maskedSeed, mgf1(maskedDb, hash.size, hash));
  const db = xor(maskedDb, mgf1(seed, maskedDb.length, hash));

  const labelHash = hash.hash(label);
  let bad = encoded[0];
  for (let i = 0; i < hash.size; i++) bad |= db[i] ^ labelHash[i];
  // Find the first 0x01 after the label hash. Only zeros may come before it.
  let start = 0;
  let searching = 1;
  for (let i = hash.size; i < db.length; i++) {
    const isOne = Number(db[i] === 1);
    const isZero = Number(db[i] === 0);
    start |= (searching & isOne) * (i + 1);
    bad |= searching & (isOne ^ 1) & (isZero ^ 1);
    searching &= isOne ^ 1;
  }
  bad |= searching;
  if (bad !== 0) throw new Error('RSA decryption failed');
  return db.slice(start);
}

/** Encrypts up to 190 bytes into one 256-byte block. The same input never gives the same output. */
export function rsaEncrypt(key: RsaPublicKey, message: Uint8Array, label = EMPTY): Uint8Array {
  const k = Math.ceil(bitLength(key.n) / 8);
  const encoded = oaepEncode(message, k, randomBytes(SHA256.size), label);
  return bigIntToBytes(rsaPublicOperation(key, bytesToBigInt(encoded)), k);
}

export function rsaDecrypt(key: RsaPrivateKey, ciphertext: Uint8Array, label = EMPTY): Uint8Array {
  const k = Math.ceil(bitLength(key.n) / 8);
  const c = bytesToBigInt(ciphertext);
  // The attacker already knows both of these facts, so failing early reveals nothing.
  if (ciphertext.length !== k || c >= key.n) throw new Error('RSA decryption failed');
  return oaepDecode(bigIntToBytes(rsaPrivateOperation(key, c), k), label);
}
