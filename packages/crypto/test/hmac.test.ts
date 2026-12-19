import { createHmac, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { fromHex, toHex, utf8 } from '../src/bytes.js';
import { hmacSha256, verifyHmacSha256 } from '../src/hmac.js';

describe('HMAC-SHA-256', () => {
  // RFC 4231. Case 5 is omitted: it only tests truncated output, which we do not offer.
  it.each([
    [
      1,
      fromHex('0b'.repeat(20)),
      utf8('Hi There'),
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
    ],
    [
      2,
      utf8('Jefe'),
      utf8('what do ya want for nothing?'),
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    ],
    [
      3,
      fromHex('aa'.repeat(20)),
      fromHex('dd'.repeat(50)),
      '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe',
    ],
    [
      4,
      fromHex('0102030405060708090a0b0c0d0e0f10111213141516171819'),
      fromHex('cd'.repeat(50)),
      '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b',
    ],
    [
      6,
      fromHex('aa'.repeat(131)),
      utf8('Test Using Larger Than Block-Size Key - Hash Key First'),
      '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
    ],
    [
      7,
      fromHex('aa'.repeat(131)),
      utf8(
        'This is a test using a larger than block-size key and a larger than block-size data. ' +
          'The key needs to be hashed before being used by the HMAC algorithm.',
      ),
      '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2',
    ],
  ])('matches RFC 4231 case %i', (_n, key, data, tag) => {
    expect(toHex(hmacSha256(key, data))).toBe(tag);
  });

  it('agrees with node:crypto around the block size', () => {
    for (const keyLength of [0, 1, 32, 63, 64, 65, 200]) {
      const key = new Uint8Array(randomBytes(keyLength));
      const data = new Uint8Array(randomBytes(150));
      expect(toHex(hmacSha256(key, data))).toBe(
        createHmac('sha256', key).update(data).digest('hex'),
      );
    }
  });

  it('verifies a good tag and rejects any change', () => {
    const key = utf8('key');
    const data = utf8('record');
    const tag = hmacSha256(key, data);
    expect(verifyHmacSha256(key, data, tag)).toBe(true);
    expect(verifyHmacSha256(key, utf8('recorD'), tag)).toBe(false);
    expect(verifyHmacSha256(utf8('kez'), data, tag)).toBe(false);
    expect(verifyHmacSha256(key, data, tag.subarray(0, 31))).toBe(false);
    for (let i = 0; i < tag.length; i++) {
      const bad = tag.slice();
      bad[i] ^= 1;
      expect(verifyHmacSha256(key, data, bad)).toBe(false);
    }
  });
});
