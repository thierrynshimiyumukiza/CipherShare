/** PBKDF2-HMAC-SHA-256 (RFC 8018, section 5.2). */

import { concatBytes } from './bytes.js';
import { hmacPads, hmacSha256 } from './hmac.js';
import {
  SHA256_BLOCK_SIZE,
  SHA256_OUTPUT_SIZE,
  sha256,
  sha256Compress,
  sha256Init,
} from './sha256.js';

/** Hash state after absorbing one 64-byte padded key. */
function stateAfter(pad: Uint8Array): Int32Array {
  const w = new Int32Array(64);
  const view = new DataView(pad.buffer, pad.byteOffset, pad.byteLength);
  for (let i = 0; i < 16; i++) w[i] = view.getInt32(4 * i);
  const state = sha256Init();
  sha256Compress(state, w);
  return state;
}

/**
 * Derives `length` bytes. Every HMAC uses the same password, so the two padded-key blocks are
 * hashed once and reused. That halves the work for us exactly as it does for an attacker.
 */
export function pbkdf2Sha256(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number,
): Uint8Array {
  if (!Number.isSafeInteger(iterations) || iterations < 1) throw new Error('Invalid iterations');
  if (!Number.isSafeInteger(length) || length < 1) throw new Error('Invalid output length');

  const { inner, outer } = hmacPads(sha256, SHA256_BLOCK_SIZE, password);
  const innerState = stateAfter(inner);
  const outerState = stateAfter(outer);

  const w = new Int32Array(64);
  const state = new Int32Array(8);
  // Puts a 32-byte digest in the block, padded as the end of a 96-byte message (key pad + digest).
  const loadDigest = (digest: Int32Array) => {
    w.set(digest);
    w[8] = 0x80000000 | 0;
    w.fill(0, 9, 15);
    w[15] = (SHA256_BLOCK_SIZE + SHA256_OUTPUT_SIZE) * 8;
  };

  const blocks = Math.ceil(length / SHA256_OUTPUT_SIZE);
  const out = new Uint8Array(blocks * SHA256_OUTPUT_SIZE);
  const outView = new DataView(out.buffer);

  for (let block = 1; block <= blocks; block++) {
    const index = new Uint8Array(4);
    new DataView(index.buffer).setUint32(0, block);
    const first = hmacSha256(password, concatBytes(salt, index));

    const u = new Int32Array(8);
    const firstView = new DataView(first.buffer);
    for (let i = 0; i < 8; i++) u[i] = firstView.getInt32(4 * i);
    const total = u.slice();

    for (let n = 1; n < iterations; n++) {
      loadDigest(u);
      state.set(innerState);
      sha256Compress(state, w);
      loadDigest(state);
      u.set(outerState);
      sha256Compress(u, w);
      for (let i = 0; i < 8; i++) total[i] ^= u[i];
    }
    for (let i = 0; i < 8; i++) {
      outView.setInt32((block - 1) * SHA256_OUTPUT_SIZE + 4 * i, total[i]);
    }
  }
  return out.slice(0, length);
}
