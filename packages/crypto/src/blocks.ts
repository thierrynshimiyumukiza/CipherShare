/**
 * Long data: split into numbered blocks, encrypt each one, then tag the whole result (SRS 4.3, 4.6).
 *
 * Sealed layout, integers big-endian:
 *   version (1) | algorithm (1) | block count (4) | blocks | HMAC-SHA-256 tag (32)
 * and each block is:
 *   block number from 0 (4) | RSA or EC-ElGamal ciphertext (256 or 66)
 *
 * The tag covers everything before it plus a context, so blocks cannot be changed, removed, reordered
 * or moved to another record.
 */

import { concatBytes } from './bytes.js';
import {
  ELGAMAL_BLOCK_SIZE,
  ELGAMAL_MAX_MESSAGE,
  elgamalDecrypt,
  elgamalEncrypt,
} from './elgamal.js';
import { hmacSha256, verifyHmacSha256 } from './hmac.js';
import type { Point } from './p256.js';
import {
  RSA_BLOCK_SIZE,
  RSA_MAX_MESSAGE,
  type RsaPrivateKey,
  type RsaPublicKey,
  rsaDecrypt,
  rsaEncrypt,
} from './rsa.js';

const FORMAT_VERSION = 1;
const HEADER_SIZE = 6;
const NUMBER_SIZE = 4;
const TAG_SIZE = 32;

interface Algorithm {
  id: number;
  plainSize: number;
  cipherSize: number;
}
const RSA: Algorithm = { id: 1, plainSize: RSA_MAX_MESSAGE, cipherSize: RSA_BLOCK_SIZE };
const ECC: Algorithm = { id: 2, plainSize: ELGAMAL_MAX_MESSAGE, cipherSize: ELGAMAL_BLOCK_SIZE };

/** Called after each block, so a worker can report progress. */
export type Progress = (done: number, total: number) => void;

function uint32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

/**
 * Joins fields with a length before each one. Without the lengths, ("ab", "c") and ("a", "bc") would
 * have the same HMAC tag. Use it for every record tag and every sealing context.
 */
export function encodeFields(...fields: Uint8Array[]): Uint8Array {
  return concatBytes(...fields.flatMap((field) => [uint32(field.length), field]));
}

function seal(
  algorithm: Algorithm,
  encrypt: (chunk: Uint8Array) => Uint8Array,
  macKey: Uint8Array,
  context: Uint8Array,
  data: Uint8Array,
  onProgress?: Progress,
): Uint8Array {
  const { id, plainSize, cipherSize } = algorithm;
  // Empty data still gets one block.
  const count = Math.max(1, Math.ceil(data.length / plainSize));
  const stride = NUMBER_SIZE + cipherSize;
  const body = new Uint8Array(HEADER_SIZE + count * stride);
  const view = new DataView(body.buffer);
  body[0] = FORMAT_VERSION;
  body[1] = id;
  view.setUint32(2, count);
  for (let i = 0; i < count; i++) {
    const at = HEADER_SIZE + i * stride;
    view.setUint32(at, i);
    body.set(encrypt(data.subarray(i * plainSize, (i + 1) * plainSize)), at + NUMBER_SIZE);
    onProgress?.(i + 1, count);
  }
  return concatBytes(body, hmacSha256(macKey, encodeFields(context, body)));
}

function open(
  algorithm: Algorithm,
  decrypt: (block: Uint8Array) => Uint8Array,
  macKey: Uint8Array,
  context: Uint8Array,
  sealed: Uint8Array,
  onProgress?: Progress,
): Uint8Array {
  // Nothing is decrypted, or even read, until the tag is correct.
  const bodyLength = Math.max(0, sealed.length - TAG_SIZE);
  const body = sealed.subarray(0, bodyLength);
  if (!verifyHmacSha256(macKey, encodeFields(context, body), sealed.subarray(bodyLength))) {
    throw new Error('Integrity check failed');
  }

  const { id, plainSize, cipherSize } = algorithm;
  const stride = NUMBER_SIZE + cipherSize;
  if (body.length < HEADER_SIZE || body[0] !== FORMAT_VERSION || body[1] !== id) {
    throw new Error('Unsupported sealed data');
  }
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const count = view.getUint32(2);
  if (count === 0 || body.length !== HEADER_SIZE + count * stride) {
    throw new Error('Malformed sealed data');
  }
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    const at = HEADER_SIZE + i * stride;
    if (view.getUint32(at) !== i) throw new Error('Malformed sealed data');
    const chunk = decrypt(body.subarray(at + NUMBER_SIZE, at + stride));
    if (i < count - 1 && chunk.length !== plainSize) throw new Error('Malformed sealed data');
    chunks.push(chunk);
    onProgress?.(i + 1, count);
  }
  return concatBytes(...chunks);
}

/** Seals file contents. */
export function rsaSeal(
  key: RsaPublicKey,
  macKey: Uint8Array,
  context: Uint8Array,
  data: Uint8Array,
  onProgress?: Progress,
): Uint8Array {
  return seal(RSA, (chunk) => rsaEncrypt(key, chunk), macKey, context, data, onProgress);
}

export function rsaOpen(
  key: RsaPrivateKey,
  macKey: Uint8Array,
  context: Uint8Array,
  sealed: Uint8Array,
  onProgress?: Progress,
): Uint8Array {
  return open(RSA, (block) => rsaDecrypt(key, block), macKey, context, sealed, onProgress);
}

/** Seals short fields: post text, profile fields, TOTP secrets and keys. */
export function eccSeal(
  key: Point,
  macKey: Uint8Array,
  context: Uint8Array,
  data: Uint8Array,
  onProgress?: Progress,
): Uint8Array {
  return seal(ECC, (chunk) => elgamalEncrypt(key, chunk), macKey, context, data, onProgress);
}

export function eccOpen(
  key: bigint,
  macKey: Uint8Array,
  context: Uint8Array,
  sealed: Uint8Array,
  onProgress?: Progress,
): Uint8Array {
  return open(ECC, (block) => elgamalDecrypt(key, block), macKey, context, sealed, onProgress);
}

/** The exact size of sealed data, so a server can check an upload it cannot read. */
export function sealedSize(algorithm: 'rsa' | 'ecc', length: number): number {
  const { plainSize, cipherSize } = algorithm === 'rsa' ? RSA : ECC;
  const count = Math.max(1, Math.ceil(length / plainSize));
  return HEADER_SIZE + count * (NUMBER_SIZE + cipherSize) + TAG_SIZE;
}
