import { checkPrimeSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  bigIntToBytes,
  bitLength,
  bytesToBigInt,
  isProbablePrime,
  mod,
  modInv,
  modPow,
  randomInRange,
  randomPrime,
} from '../src/bigint.js';
import { toHex } from '../src/bytes.js';

const P256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;

describe('BigInt utilities', () => {
  it('converts to and from fixed-length bytes', () => {
    expect(toHex(bigIntToBytes(0x1234n, 4))).toBe('00001234');
    expect(bytesToBigInt(bigIntToBytes(P256, 32))).toBe(P256);
    expect(bytesToBigInt(new Uint8Array())).toBe(0n);
    expect(() => bigIntToBytes(256n, 1)).toThrow();
    expect(() => bigIntToBytes(-1n, 4)).toThrow();
  });

  it('computes modPow on known values', () => {
    expect(modPow(4n, 13n, 497n)).toBe(445n);
    expect(modPow(-2n, 3n, 11n)).toBe(3n);
    expect(modPow(5n, 0n, 7n)).toBe(1n);
    expect(modPow(5n, 0n, 1n)).toBe(0n);
    expect(modPow(3n, P256 - 1n, P256)).toBe(1n); // Fermat
    expect(() => modPow(2n, -1n, 7n)).toThrow();
  });

  it('agrees with direct multiplication across the window boundary', () => {
    const m = (1n << 127n) - 1n;
    for (let e = 0n; e < 80n; e++) expect(modPow(123456789n, e, m)).toBe(123456789n ** e % m);
    // Exponent laws exercise the long-exponent path.
    const [a, b] = [randomInRange(1n << 200n, P256), randomInRange(1n << 200n, P256)];
    expect(modPow(7n, a + b, P256)).toBe((modPow(7n, a, P256) * modPow(7n, b, P256)) % P256);
  });

  it('inverts, and refuses values with no inverse', () => {
    expect(modInv(3n, 11n)).toBe(4n);
    expect(modInv(-3n, 11n)).toBe(7n);
    for (let i = 0; i < 50; i++) {
      const a = randomInRange(1n, P256);
      expect(mod(a * modInv(a, P256), P256)).toBe(1n);
    }
    expect(() => modInv(6n, 9n)).toThrow();
    expect(() => modInv(0n, 7n)).toThrow();
  });

  it('draws every value of a range and nothing outside it, evenly', () => {
    const counts = new Map<bigint, number>();
    for (let i = 0; i < 6000; i++) {
      const v = randomInRange(10n, 16n);
      counts.set(v, (counts.get(v) ?? 0) + 1);
    }
    expect([...counts.keys()].sort()).toEqual([10n, 11n, 12n, 13n, 14n, 15n]);
    // Expected 1000 each, standard deviation about 29. This allows more than 8 deviations.
    for (const n of counts.values()) expect(Math.abs(n - 1000)).toBeLessThan(250);
    expect(randomInRange(5n, 6n)).toBe(5n);
    expect(() => randomInRange(5n, 5n)).toThrow();
  });

  it('recognises known primes', () => {
    for (const p of [2n, 3n, 1999n, 2003n, 104729n, P256, (1n << 521n) - 1n]) {
      expect(isProbablePrime(p)).toBe(true);
    }
  });

  it('rejects composites, Carmichael numbers and strong pseudoprimes', () => {
    const carmichael = [561n, 41041n, 825265n, 321197185n];
    // Passes Miller-Rabin for every prime base up to 37, so fixed bases would accept it.
    const strong = 318665857834031151167461n;
    // Carmichael, (6k+1)(12k+1)(18k+1): no factor small enough for trial division.
    const k = 1515n;
    const chernick = (6n * k + 1n) * (12n * k + 1n) * (18n * k + 1n);
    for (const n of [0n, 1n, 4n, 2003n * 2011n, ...carmichael, strong, chernick, P256 * 3n]) {
      expect(isProbablePrime(n)).toBe(false);
    }
  });

  it('agrees with OpenSSL on 2000 consecutive odd numbers', () => {
    const start = randomInRange(1n << 64n, 1n << 65n) | 1n;
    for (let i = 0n; i < 2000n; i++) {
      const n = start + 2n * i;
      expect(isProbablePrime(n)).toBe(checkPrimeSync(n));
    }
  });

  it('generates primes of the exact size, confirmed by OpenSSL', () => {
    for (const bits of [64, 512, 1024]) {
      const p = randomPrime(bits);
      expect(bitLength(p)).toBe(bits);
      expect(p >> BigInt(bits - 2)).toBe(3n);
      expect(checkPrimeSync(p)).toBe(true);
    }
  });
});
