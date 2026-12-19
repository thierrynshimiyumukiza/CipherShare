import { createECDH, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { bigIntToBytes } from '../src/bigint.js';
import { toHex, utf8 } from '../src/bytes.js';
import {
  ELGAMAL_BLOCK_SIZE,
  elgamalDecrypt,
  elgamalEncrypt,
  elgamalEncryptPoint,
  koblitzDecode,
  koblitzEncode,
} from '../src/elgamal.js';
import {
  P256_G,
  addPoints,
  eccKeyPair,
  encodePoint,
  generateEccKey,
  isOnCurve,
  negate,
} from '../src/p256.js';

const key = generateEccKey();

describe('Koblitz encoding', () => {
  it('round-trips every length from 0 to 30 onto the curve', () => {
    for (let length = 0; length <= 30; length++) {
      for (const message of [
        new Uint8Array(randomBytes(length)),
        new Uint8Array(length),
        new Uint8Array(length).fill(0xff),
      ]) {
        const point = koblitzEncode(message);
        expect(isOnCurve(point)).toBe(true);
        expect(toHex(koblitzDecode(point))).toBe(toHex(message));
      }
    }
  });

  it('refuses long messages and points that encode nothing', () => {
    expect(() => koblitzEncode(new Uint8Array(31))).toThrow('too long');
    expect(() => koblitzDecode(P256_G)).toThrow('decryption failed');
  });
});

describe('EC-ElGamal', () => {
  // No standard publishes EC-ElGamal vectors. With the RFC 5903 section 8.1 keys, kG and the x of
  // kQ are published, so both halves of the ciphertext can be checked against the RFC.
  it('is built from the RFC 5903 values', () => {
    const k = 0xc88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433n;
    const { publicKey } =
      eccKeyPair(0xc6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53n);
    const m = koblitzEncode(utf8('CipherShare'));
    const [c1, c2] = elgamalEncryptPoint(publicKey, m, k)!;
    expect(c1.x).toBe(0xdad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180n);
    expect(addPoints(c2, negate(m))?.x).toBe(
      0xd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442den,
    );
  });

  it('masks the message with the secret OpenSSL computes', () => {
    const m = koblitzEncode(utf8('interop'));
    const k = generateEccKey();
    const [c1, c2] = elgamalEncryptPoint(key.publicKey, m, k.privateKey)!;
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(bigIntToBytes(key.privateKey, 32));
    const secret = ecdh.computeSecret(encodePoint(c1)).toString('hex');
    expect(toHex(bigIntToBytes(addPoints(c2, negate(m))!.x, 32))).toBe(secret);
  });

  it('round-trips every length from 0 to 30', () => {
    for (let length = 0; length <= 30; length++) {
      const message = new Uint8Array(randomBytes(length));
      const c = elgamalEncrypt(key.publicKey, message);
      expect(c).toHaveLength(ELGAMAL_BLOCK_SIZE);
      expect(toHex(elgamalDecrypt(key.privateKey, c))).toBe(toHex(message));
    }
  });

  it('uses a fresh k every time', () => {
    const firstHalves = new Set<string>();
    for (let i = 0; i < 20; i++) {
      firstHalves.add(toHex(elgamalEncrypt(key.publicKey, utf8('same')).subarray(0, 33)));
    }
    expect(firstHalves.size).toBe(20);
  });

  it('fails with the wrong key or a malformed ciphertext', () => {
    const c = elgamalEncrypt(key.publicKey, utf8('secret'));
    // A wrong key gives a random point, which decodes as valid with probability below 2^-11 per try
    // and never to this message. The HMAC check is what detects tampering.
    let opened = '';
    try {
      opened = toHex(elgamalDecrypt(generateEccKey().privateKey, c));
    } catch {
      // expected
    }
    expect(opened).not.toBe(toHex(utf8('secret')));
    expect(() => elgamalDecrypt(key.privateKey, c.subarray(1))).toThrow();
    expect(() => elgamalDecrypt(key.privateKey, new Uint8Array(66))).toThrow();
  });
});
