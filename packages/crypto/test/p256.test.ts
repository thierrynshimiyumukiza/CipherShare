import { createECDH } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { bigIntToBytes } from '../src/bigint.js';
import { fromHex, toHex } from '../src/bytes.js';
import {
  P256_G,
  P256_ORDER,
  addPoints,
  decodePoint,
  eccKeyPair,
  encodePoint,
  generateEccKey,
  isOnCurve,
  multiply,
  multiplyBase,
  negate,
} from '../src/p256.js';

describe('P-256', () => {
  // NIST point multiplication examples for P-256: k, x, y of kG.
  it.each([
    [1n, P256_G.x, P256_G.y],
    [
      2n,
      0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978n,
      0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1n,
    ],
    [
      3n,
      0x5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6cn,
      0x8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032n,
    ],
    [
      112233445566778899n,
      0x339150844ec15234807fe862a86be77977dbfb3ae3d96f4c22795513aeaab82fn,
      0xb1c14ddfdc8ec1b2583f51e85a5eb3a155840f2034730e9b5ada38b674336a21n,
    ],
    [
      P256_ORDER - 1n,
      P256_G.x,
      0xb01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0an,
    ],
  ])('matches the published multiple of G for k = %s', (k, x, y) => {
    expect(multiplyBase(k)).toEqual({ x, y });
    expect(multiply(P256_G, k)).toEqual({ x, y });
  });

  it('matches the RFC 5903 section 8.1 key agreement', () => {
    const i = eccKeyPair(0xc88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433n);
    const r = eccKeyPair(0xc6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53n);
    expect(i.publicKey).toEqual({
      x: 0xdad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180n,
      y: 0x5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3n,
    });
    expect(r.publicKey).toEqual({
      x: 0xd12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63n,
      y: 0x56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872abn,
    });
    const shared = multiply(r.publicKey, i.privateKey);
    expect(shared?.x).toBe(0xd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442den);
    expect(multiply(i.publicKey, r.privateKey)).toEqual(shared);
  });

  it('agrees with OpenSSL on random public keys and shared secrets', () => {
    for (let n = 0; n < 25; n++) {
      const a = generateEccKey();
      const b = generateEccKey();
      const ecdh = createECDH('prime256v1');
      ecdh.setPrivateKey(bigIntToBytes(a.privateKey, 32));
      expect(toHex(encodePoint(a.publicKey))).toBe(ecdh.getPublicKey('hex', 'compressed'));
      const secret = ecdh.computeSecret(encodePoint(b.publicKey)).toString('hex');
      expect(toHex(bigIntToBytes(multiply(b.publicKey, a.privateKey)!.x, 32))).toBe(secret);
    }
  });

  it('handles infinity, doubling and opposite points', () => {
    expect(multiplyBase(0n)).toBeNull();
    expect(multiply(P256_G, 0n)).toBeNull();
    expect(addPoints(P256_G, negate(P256_G))).toBeNull();
    expect(addPoints(P256_G, P256_G)).toEqual(multiplyBase(2n));
    expect(addPoints(multiplyBase(P256_ORDER - 1n)!, multiplyBase(2n)!)).toEqual(P256_G);
  });

  it('refuses scalars out of range', () => {
    for (const k of [-1n, P256_ORDER]) {
      expect(() => multiplyBase(k)).toThrow();
      expect(() => multiply(P256_G, k)).toThrow();
    }
    expect(() => eccKeyPair(0n)).toThrow();
  });

  it('round-trips encoded points and refuses invalid ones', () => {
    for (let n = 0; n < 10; n++) {
      const { publicKey } = generateEccKey();
      expect(isOnCurve(publicKey)).toBe(true);
      expect(decodePoint(encodePoint(publicKey))).toEqual(publicKey);
    }
    expect(isOnCurve({ x: P256_G.x, y: P256_G.y + 1n })).toBe(false);
    const x = '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296';
    for (const bad of ['', '00', '04' + x, '02' + x.slice(2), '02' + 'ff'.repeat(32)]) {
      expect(() => decodePoint(fromHex(bad))).toThrow('Invalid curve point');
    }
    // About half of all x values have no point. Every result must be one or the other.
    let rejected = 0;
    for (let v = 1; v <= 40; v++) {
      const bytes = fromHex('02' + v.toString(16).padStart(64, '0'));
      try {
        expect(isOnCurve(decodePoint(bytes))).toBe(true);
      } catch {
        rejected++;
      }
    }
    expect(rejected).toBeGreaterThan(5);
    expect(rejected).toBeLessThan(35);
  });
});
