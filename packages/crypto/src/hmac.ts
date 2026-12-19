/** HMAC (RFC 2104) over our own hash functions. */

import { concatBytes, constantTimeEqual } from './bytes.js';
import { SHA256_BLOCK_SIZE, sha256 } from './sha256.js';

type HashFunction = (data: Uint8Array) => Uint8Array;

/** Builds the inner and outer padded keys: key XOR 0x36.. and key XOR 0x5c.. */
export function hmacPads(
  hash: HashFunction,
  blockSize: number,
  key: Uint8Array,
): { inner: Uint8Array; outer: Uint8Array } {
  const block = new Uint8Array(blockSize);
  block.set(key.length > blockSize ? hash(key) : key);
  return { inner: block.map((b) => b ^ 0x36), outer: block.map((b) => b ^ 0x5c) };
}

export function hmac(
  hash: HashFunction,
  blockSize: number,
  key: Uint8Array,
  data: Uint8Array,
): Uint8Array {
  const { inner, outer } = hmacPads(hash, blockSize, key);
  return hash(concatBytes(outer, hash(concatBytes(inner, data))));
}

export function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha256, SHA256_BLOCK_SIZE, key, data);
}

/** Checks a full-length tag in constant time. Truncated tags are rejected. */
export function verifyHmacSha256(key: Uint8Array, data: Uint8Array, tag: Uint8Array): boolean {
  return constantTimeEqual(hmacSha256(key, data), tag);
}
