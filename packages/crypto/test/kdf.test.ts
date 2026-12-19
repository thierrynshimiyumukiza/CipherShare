import { randomBytes } from 'node:crypto';
import { expect, it } from 'vitest';
import { fromBase64, fromHex, toBase64, toHex } from '../src/bytes.js';
import { eccSeal, rsaSeal, sealedSize } from '../src/blocks.js';
import { unwrapKey, wrapKey } from '../src/elgamal.js';
import { deriveEccKey, hkdfExpand } from '../src/kdf.js';
import { generateEccKey } from '../src/p256.js';
import { generateRsaKey } from '../src/rsa.js';

const secret = fromHex('077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5');

it('matches RFC 5869 test case 1 (expand step)', () => {
  expect(toHex(hkdfExpand(secret, fromHex('f0f1f2f3f4f5f6f7f8f9'), 42))).toBe(
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
  );
});

it('derives a fixed ECC key per secret and label', () => {
  expect(deriveEccKey(secret, 'a')).toEqual(deriveEccKey(secret, 'a'));
  expect(deriveEccKey(secret, 'a').privateKey).not.toBe(deriveEccKey(secret, 'b').privateKey);
});

it('wraps keys, and never returns the key after a change', () => {
  const ecc = generateEccKey();
  const key = new Uint8Array(randomBytes(32));
  const wrapped = wrapKey(ecc.publicKey, key);
  expect(wrapped).toHaveLength(132);
  expect(toHex(unwrapKey(ecc.privateKey, wrapped))).toBe(toHex(key));
  expect(() => wrapKey(ecc.publicKey, key.subarray(1))).toThrow();
  expect(() => unwrapKey(ecc.privateKey, wrapped.subarray(1))).toThrow();
  const bad = wrapped.slice();
  bad[33] ^= 1; // the other point with the same x
  let opened = '';
  try {
    opened = toHex(unwrapKey(ecc.privateKey, bad));
  } catch {
    // expected
  }
  expect(opened).not.toBe(toHex(key));
});

it('agrees with Node on base64 and refuses malformed text', () => {
  for (const length of [0, 1, 2, 3, 20_000]) {
    const bytes = new Uint8Array(randomBytes(length));
    expect(toBase64(bytes)).toBe(Buffer.from(bytes).toString('base64'));
    expect(toHex(fromBase64(toBase64(bytes)))).toBe(toHex(bytes));
  }
  for (const bad of ['a', 'ab c', '****', 'ab\n=']) expect(() => fromBase64(bad)).toThrow();
});

it('predicts sealed sizes', () => {
  const [rsa, ecc, key] = [generateRsaKey(), generateEccKey(), new Uint8Array(32)];
  for (const n of [0, 30, 31, 190, 191]) {
    const data = new Uint8Array(n);
    expect(rsaSeal(rsa, key, key, data)).toHaveLength(sealedSize('rsa', n));
    expect(eccSeal(ecc.publicKey, key, key, data)).toHaveLength(sealedSize('ecc', n));
  }
});
