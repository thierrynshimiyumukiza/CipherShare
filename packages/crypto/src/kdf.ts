/** Turns one strong secret into several independent keys. */

import { bytesToBigInt, mod } from './bigint.js';
import { concatBytes, utf8 } from './bytes.js';
import { hmacSha256 } from './hmac.js';
import { type EccKeyPair, P256_ORDER, eccKeyPair } from './p256.js';

/** HKDF-Expand with SHA-256 (RFC 5869, section 2.3). `secret` must already be uniformly random. */
export function hkdfExpand(secret: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  if (length < 1 || length > 255 * 32) throw new Error('Invalid output length');
  let block: Uint8Array = new Uint8Array();
  let out: Uint8Array = new Uint8Array();
  for (let i = 1; out.length < length; i++) {
    block = hmacSha256(secret, concatBytes(block, info, Uint8Array.of(i)));
    out = concatBytes(out, block);
  }
  return out.slice(0, length);
}

/** An ECC key pair fixed by the secret and label. 384 bits make the modulo bias negligible. */
export function deriveEccKey(secret: Uint8Array, label: string): EccKeyPair {
  const wide = bytesToBigInt(hkdfExpand(secret, utf8(label), 48));
  return eccKeyPair(mod(wide, P256_ORDER - 1n) + 1n);
}
