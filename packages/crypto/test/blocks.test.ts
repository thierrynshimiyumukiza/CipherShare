import { randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { concatBytes, toHex, utf8 } from '../src/bytes.js';
import { eccOpen, eccSeal, encodeFields, rsaOpen, rsaSeal } from '../src/blocks.js';
import { hmacSha256 } from '../src/hmac.js';
import {
  decodeEccPrivateKey,
  decodeRsaPrivateKey,
  decodeRsaPublicKey,
  encodeEccPrivateKey,
  encodeRsaPrivateKey,
  encodeRsaPublicKey,
} from '../src/keys.js';
import { generateEccKey } from '../src/p256.js';
import { generateRsaKey, rsaPublicKey } from '../src/rsa.js';

const rsa = generateRsaKey();
const ecc = generateEccKey();
const macKey = new Uint8Array(randomBytes(32));
const context = encodeFields(utf8('post-1'), utf8('file'));
const random = (n: number) => new Uint8Array(randomBytes(n));

const schemes = [
  {
    name: 'RSA',
    plain: 190,
    stride: 260,
    seal: (d: Uint8Array) => rsaSeal(rsa, macKey, context, d),
    open: (s: Uint8Array, key = macKey, ctx = context) => rsaOpen(rsa, key, ctx, s),
  },
  {
    name: 'EC-ElGamal',
    plain: 30,
    stride: 70,
    seal: (d: Uint8Array) => eccSeal(ecc.publicKey, macKey, context, d),
    open: (s: Uint8Array, key = macKey, ctx = context) => eccOpen(ecc.privateKey, key, ctx, s),
  },
];

describe.each(schemes)('sealing with $name', ({ plain, stride, seal, open }) => {
  it('round-trips lengths around the block boundaries, at the expected size', () => {
    for (const length of [0, 1, plain - 1, plain, plain + 1, 3 * plain, 3 * plain + 7]) {
      const data = random(length);
      const sealed = seal(data);
      expect(sealed).toHaveLength(6 + Math.max(1, Math.ceil(length / plain)) * stride + 32);
      expect(toHex(open(sealed))).toBe(toHex(data));
    }
  });

  it('detects a change to any part', () => {
    const sealed = seal(random(2 * plain));
    for (const at of [0, 1, 5, 6, 9, 10, 6 + stride, sealed.length - 33, sealed.length - 1]) {
      const bad = sealed.slice();
      bad[at] ^= 1;
      expect(() => open(bad)).toThrow('Integrity check failed');
    }
  });

  it('detects removed, reordered, repeated and appended blocks', () => {
    const sealed = seal(random(3 * plain));
    const header = sealed.subarray(0, 6);
    const tag = sealed.subarray(sealed.length - 32);
    const [a, b, c] = [0, 1, 2].map((i) => sealed.subarray(6 + i * stride, 6 + (i + 1) * stride));
    for (const blocks of [
      [a, b],
      [b, a, c],
      [a, a, c],
      [a, b, c, c],
    ]) {
      expect(() => open(concatBytes(header, ...blocks, tag))).toThrow('Integrity check failed');
    }
  });

  it('refuses another context, another MAC key and truncated input', () => {
    const sealed = seal(utf8('hello'));
    expect(() => open(sealed, random(32))).toThrow('Integrity check failed');
    const otherPost = encodeFields(utf8('post-2'), utf8('file'));
    expect(() => open(sealed, macKey, otherPost)).toThrow('Integrity check failed');
    for (const n of [0, 5, 31, 32, 40]) {
      expect(() => open(sealed.subarray(0, n))).toThrow('Integrity check failed');
    }
  });

  it('refuses malformed data even when its tag is valid', () => {
    const sealed = seal(random(2 * plain));
    const body = sealed.subarray(0, sealed.length - 32);
    const retag = (b: Uint8Array) => concatBytes(b, hmacSha256(macKey, encodeFields(context, b)));
    const edit = (at: number, value: number) => {
      const b = body.slice();
      b[at] = value;
      return retag(b);
    };
    expect(() => open(retag(body))).not.toThrow();
    expect(() => open(edit(0, 9))).toThrow('Unsupported');
    expect(() => open(edit(1, 9))).toThrow('Unsupported');
    expect(() => open(edit(5, 3))).toThrow('Malformed');
    expect(() => open(edit(9, 1))).toThrow('Malformed');
    expect(() => open(retag(new Uint8Array()))).toThrow('Unsupported');
  });
});

it('keeps the two algorithms apart', () => {
  const sealed = eccSeal(ecc.publicKey, macKey, context, utf8('x'));
  expect(() => rsaOpen(rsa, macKey, context, sealed)).toThrow('Unsupported');
});

it('reports progress after every block', () => {
  const onProgress = vi.fn();
  const sealed = eccSeal(ecc.publicKey, macKey, context, random(61), onProgress);
  expect(onProgress.mock.calls).toEqual([
    [1, 3],
    [2, 3],
    [3, 3],
  ]);
  eccOpen(ecc.privateKey, macKey, context, sealed, onProgress);
  expect(onProgress).toHaveBeenCalledTimes(6);
});

it('encodes fields without ambiguity', () => {
  const join = (...f: string[]) => toHex(encodeFields(...f.map(utf8)));
  expect(join('ab', 'c')).not.toBe(join('a', 'bc'));
  expect(join('a')).not.toBe(join('a', ''));
  expect(join('ab')).toBe('000000026162');
});

describe('key serialization', () => {
  it('round-trips every key type', () => {
    expect(decodeRsaPublicKey(encodeRsaPublicKey(rsa))).toEqual(rsaPublicKey(rsa));
    expect(decodeRsaPrivateKey(encodeRsaPrivateKey(rsa))).toEqual(rsa);
    expect(decodeEccPrivateKey(encodeEccPrivateKey(ecc))).toEqual(ecc);
  });

  it('seals an RSA private key under ECC, as SRS 4.4 requires', () => {
    const sealed = eccSeal(ecc.publicKey, macKey, context, encodeRsaPrivateKey(rsa));
    const opened = eccOpen(ecc.privateKey, macKey, context, sealed);
    expect(decodeRsaPrivateKey(opened)).toEqual(rsa);
  });

  it('refuses malformed keys', () => {
    const n = encodeRsaPublicKey(rsa);
    const even = n.slice();
    even[255] &= 0xfe;
    const short = n.slice();
    short[0] = 0;
    for (const bad of [even, short, n.subarray(1), new Uint8Array(256)]) {
      expect(() => decodeRsaPublicKey(bad)).toThrow('Invalid RSA public key');
    }
    expect(() => decodeRsaPrivateKey(new Uint8Array(256))).toThrow('Invalid RSA private key');
    expect(() => decodeRsaPrivateKey(n.subarray(1))).toThrow('Invalid RSA private key');
    expect(() => decodeEccPrivateKey(new Uint8Array(32))).toThrow();
    expect(() => decodeEccPrivateKey(new Uint8Array(32).fill(0xff))).toThrow();
    expect(() => decodeEccPrivateKey(new Uint8Array(31))).toThrow('Invalid ECC private key');
  });
});
