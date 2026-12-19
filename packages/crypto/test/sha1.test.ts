import { createHash, createHmac, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { fromHex, toHex, utf8 } from '../src/bytes.js';
import { hmacSha1, sha1 } from '../src/sha1.js';

describe('SHA-1', () => {
  // FIPS 180-4 example messages (NIST CSRC) and the empty message.
  it.each([
    ['empty', '', 'da39a3ee5e6b4b0d3255bfef95601890afd80709'],
    ['abc', 'abc', 'a9993e364706816aba3e25717850c26c9cd0d89d'],
    [
      'two blocks',
      'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
      '84983e441c3bd26ebaae4aa1f95129e5e54670f1',
    ],
    ['one million a', 'a'.repeat(1_000_000), '34aa973cd4c4daa4f61eeb2bdbad27316534016f'],
  ])('matches the NIST vector: %s', (_name, message, digest) => {
    expect(toHex(sha1(utf8(message)))).toBe(digest);
  });

  it('agrees with node:crypto for every length from 0 to 200', () => {
    const data = new Uint8Array(randomBytes(200));
    for (let n = 0; n <= 200; n++) {
      const part = data.subarray(0, n);
      expect(toHex(sha1(part))).toBe(createHash('sha1').update(part).digest('hex'));
    }
  });
});

describe('HMAC-SHA-1', () => {
  // RFC 2202. Case 5 is omitted: it only adds truncated output.
  const long = fromHex('aa'.repeat(80));
  it.each([
    [1, fromHex('0b'.repeat(20)), utf8('Hi There'), 'b617318655057264e28bc0b6fb378c8ef146be00'],
    [
      2,
      utf8('Jefe'),
      utf8('what do ya want for nothing?'),
      'effcdf6ae5eb2fa2d27416d5f184df9c259a7c79',
    ],
    [
      3,
      fromHex('aa'.repeat(20)),
      fromHex('dd'.repeat(50)),
      '125d7342b9ac11cd91a39af48aa17b4f63f175d3',
    ],
    [
      4,
      fromHex('0102030405060708090a0b0c0d0e0f10111213141516171819'),
      fromHex('cd'.repeat(50)),
      '4c9007f4026250c6bc8414f9bf50c86c2d7235da',
    ],
    [
      6,
      long,
      utf8('Test Using Larger Than Block-Size Key - Hash Key First'),
      'aa4ae5e15272d00e95705637ce8a3b55ed402112',
    ],
    [
      7,
      long,
      utf8('Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data'),
      'e8e99d0f45237d786d6bbaa7965c7808bbff1a91',
    ],
  ])('matches RFC 2202 case %i', (_n, key, data, tag) => {
    expect(toHex(hmacSha1(key, data))).toBe(tag);
    expect(createHmac('sha1', key).update(data).digest('hex')).toBe(tag);
  });
});
