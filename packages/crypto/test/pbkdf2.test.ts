import { pbkdf2Sync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { toHex, utf8 } from '../src/bytes.js';
import { pbkdf2Sha256 } from '../src/pbkdf2.js';

describe('PBKDF2-HMAC-SHA-256', () => {
  // RFC 7914, section 11.
  it.each([
    [
      'passwd',
      'salt',
      1,
      '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc' +
        '49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
    ],
    [
      'Password',
      'NaCl',
      80_000,
      '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56' +
        'a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
    ],
  ])('matches RFC 7914: %s/%s, %i iterations', (password, salt, iterations, expected) => {
    expect(toHex(pbkdf2Sha256(utf8(password), utf8(salt), iterations, 64))).toBe(expected);
  });

  it('agrees with node:crypto for long passwords and partial blocks', () => {
    for (const passwordLength of [0, 8, 64, 65, 130]) {
      for (const length of [1, 32, 33, 80]) {
        const password = utf8('p'.repeat(passwordLength));
        const salt = utf8('0123456789abcdef');
        expect(toHex(pbkdf2Sha256(password, salt, 17, length))).toBe(
          pbkdf2Sync(password, salt, 17, length, 'sha256').toString('hex'),
        );
      }
    }
  });

  it('rejects invalid parameters', () => {
    const b = utf8('x');
    for (const n of [0, -1, 1.5, NaN]) {
      expect(() => pbkdf2Sha256(b, b, n, 32)).toThrow();
      expect(() => pbkdf2Sha256(b, b, 1, n)).toThrow();
    }
  });
});
