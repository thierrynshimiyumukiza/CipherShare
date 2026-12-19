/**
 * EC-ElGamal on P-256, with Koblitz encoding of bytes as curve points.
 *
 * EC-ElGamal hides a message but does not protect it from change: anyone can alter a ciphertext in a
 * predictable way. Always check the HMAC tag of a ciphertext before decrypting it.
 */

import { bigIntToBytes, bytesToBigInt, randomInRange } from './bigint.js';
import { concatBytes } from './bytes.js';
import {
  P256_ORDER,
  P256_POINT_SIZE,
  type Point,
  addPoints,
  decodePoint,
  encodePoint,
  multiply,
  multiplyBase,
  negate,
  pointFromX,
} from './p256.js';

/** The most plaintext one point can hold. */
export const ELGAMAL_MAX_MESSAGE = 30;
/** Two compressed points. */
export const ELGAMAL_BLOCK_SIZE = 2 * P256_POINT_SIZE;

/**
 * Koblitz encoding. x is: message length (1 byte), message padded with zeros (30), counter (1).
 * About half of all x values are on the curve, so we try counters until one is. All 256 fail with
 * probability about 2^-256. The first byte is at most 30, which keeps x below the field prime.
 */
export function koblitzEncode(message: Uint8Array): Point {
  if (message.length > ELGAMAL_MAX_MESSAGE) throw new Error('Message too long for one point');
  const bytes = new Uint8Array(32);
  bytes[0] = message.length;
  bytes.set(message, 1);
  const base = bytesToBigInt(bytes);
  for (let counter = 0n; counter < 256n; counter++) {
    const point = pointFromX(base + counter, false);
    if (point) return point;
  }
  throw new Error('Message could not be encoded');
}

export function koblitzDecode(point: Point): Uint8Array {
  const bytes = bigIntToBytes(point.x, 32);
  const end = 1 + bytes[0];
  if (bytes[0] > ELGAMAL_MAX_MESSAGE || bytes.subarray(end, 31).some((b) => b !== 0)) {
    throw new Error('EC-ElGamal decryption failed');
  }
  return bytes.slice(1, end);
}

/** Returns [kG, M + kQ], or null in the negligible case where a result is infinity. */
export function elgamalEncryptPoint(publicKey: Point, m: Point, k: bigint): [Point, Point] | null {
  const c1 = multiplyBase(k);
  const shared = multiply(publicKey, k);
  const c2 = shared && addPoints(m, shared);
  return c1 && c2 ? [c1, c2] : null;
}

/** Encrypts up to 30 bytes into one 66-byte block, with a fresh random k every time. */
export function elgamalEncrypt(publicKey: Point, message: Uint8Array): Uint8Array {
  const m = koblitzEncode(message);
  for (;;) {
    const pair = elgamalEncryptPoint(publicKey, m, randomInRange(1n, P256_ORDER));
    if (pair) return concatBytes(encodePoint(pair[0]), encodePoint(pair[1]));
  }
}

export function elgamalDecrypt(privateKey: bigint, ciphertext: Uint8Array): Uint8Array {
  if (ciphertext.length !== ELGAMAL_BLOCK_SIZE) throw new Error('EC-ElGamal decryption failed');
  const c1 = decodePoint(ciphertext.subarray(0, P256_POINT_SIZE));
  const c2 = decodePoint(ciphertext.subarray(P256_POINT_SIZE));
  // M = C2 - d * C1
  const shared = multiply(c1, privateKey);
  const m = shared && addPoints(c2, negate(shared));
  if (!m) throw new Error('EC-ElGamal decryption failed');
  return koblitzDecode(m);
}

/** Encrypts a 32-byte key as two blocks. There is no tag: see `unwrapKey`. */
export function wrapKey(publicKey: Point, key: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new Error('Only 32-byte keys can be wrapped');
  return concatBytes(
    elgamalEncrypt(publicKey, key.subarray(0, 16)),
    elgamalEncrypt(publicKey, key.subarray(16)),
  );
}

/**
 * Use the result only as a MAC key. If the wrapped key was altered, a different key comes out and
 * every tag made with the real one fails.
 */
export function unwrapKey(privateKey: bigint, wrapped: Uint8Array): Uint8Array {
  const key = concatBytes(
    elgamalDecrypt(privateKey, wrapped.subarray(0, ELGAMAL_BLOCK_SIZE)),
    elgamalDecrypt(privateKey, wrapped.subarray(ELGAMAL_BLOCK_SIZE)),
  );
  if (key.length !== 32) throw new Error('EC-ElGamal decryption failed');
  return key;
}
