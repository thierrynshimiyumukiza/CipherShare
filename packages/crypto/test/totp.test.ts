import { describe, expect, it } from 'vitest';
import { utf8 } from '../src/bytes.js';
import { randomBytes } from '../src/random.js';
import { base32Encode, generateTotpSecret, hotp, totp, totpUri, verifyTotp } from '../src/totp.js';

const secret = utf8('12345678901234567890');

describe('TOTP', () => {
  it('matches the RFC 4226 appendix D codes', () => {
    const codes = Array.from({ length: 10 }, (_, counter) => hotp(secret, counter));
    expect(codes.join(' ')).toBe(
      '755224 287082 359152 969429 338314 254676 287922 162583 399871 520489',
    );
  });

  it.each([
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ])('matches the RFC 6238 appendix B code at time %i', (time, code) => {
    expect(totp(secret, time, 8)).toBe(code);
  });

  it('accepts one step of drift and no more', () => {
    const now = 1_700_000_010;
    const step = Math.floor(now / 30);
    for (const drift of [-1, 0, 1]) {
      expect(verifyTotp(secret, hotp(secret, step + drift), now)).toBe(step + drift);
    }
    for (const drift of [-2, 2]) {
      expect(verifyTotp(secret, hotp(secret, step + drift), now)).toBeNull();
    }
  });

  it('refuses a code that was already used, and older codes', () => {
    const now = 1_700_000_010;
    const step = Math.floor(now / 30);
    expect(verifyTotp(secret, hotp(secret, step), now, step)).toBeNull();
    expect(verifyTotp(secret, hotp(secret, step - 1), now, step)).toBeNull();
    expect(verifyTotp(secret, hotp(secret, step + 1), now, step)).toBe(step + 1);
  });

  it('refuses malformed codes', () => {
    for (const code of ['', '12345', '1234567', '12345a', ' 12345', '１２３４５６']) {
      expect(verifyTotp(secret, code, 59)).toBeNull();
    }
  });

  it('matches the RFC 4648 Base32 vectors, without padding', () => {
    const words = ['', 'f', 'fo', 'foo', 'foob', 'fooba', 'foobar'];
    expect(words.map((w) => base32Encode(utf8(w)))).toEqual([
      '',
      'MY',
      'MZXQ',
      'MZXW6',
      'MZXW6YQ',
      'MZXW6YTB',
      'MZXW6YTBOI',
    ]);
  });

  it('builds an authenticator URI', () => {
    expect(totpUri(secret, 'Cipher Share', 'a@b.c')).toBe(
      'otpauth://totp/Cipher%20Share:a%40b.c?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' +
        '&issuer=Cipher%20Share&algorithm=SHA1&digits=6&period=30',
    );
  });

  it('draws fresh secrets, and random output above the platform limit', () => {
    expect(generateTotpSecret()).toHaveLength(20);
    expect(generateTotpSecret()).not.toEqual(generateTotpSecret());
    const big = randomBytes(70_000);
    expect(big.subarray(65536).some((b) => b !== 0)).toBe(true);
  });
});
