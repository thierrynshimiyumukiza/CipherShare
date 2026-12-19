import { createHash, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { toHex, utf8 } from '../src/bytes.js';
import { sha256 } from '../src/sha256.js';

describe('SHA-256', () => {
  // FIPS 180-4 example messages (NIST CSRC) and the empty message.
  it.each([
    ['empty', '', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
    ['abc', 'abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
    [
      'two blocks',
      'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    ],
    [
      'one million a',
      'a'.repeat(1_000_000),
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    ],
  ])('matches the NIST vector: %s', (_name, message, digest) => {
    expect(toHex(sha256(utf8(message)))).toBe(digest);
  });

  it('agrees with node:crypto for every length from 0 to 300', () => {
    const data = new Uint8Array(randomBytes(300));
    for (let n = 0; n <= 300; n++) {
      const part = data.subarray(0, n);
      expect(toHex(sha256(part))).toBe(createHash('sha256').update(part).digest('hex'));
    }
  });

  it('reads a subarray with an offset correctly', () => {
    expect(toHex(sha256(utf8('xxabc').subarray(2)))).toBe(toHex(sha256(utf8('abc'))));
  });
});
