/**
 * Big-integer arithmetic for RSA and ECC.
 *
 * JavaScript BigInt operations do not take constant time. See docs/DECISIONS.md for what that means
 * and how RSA blinding reduces it.
 */

import { fromHex, toHex } from './bytes.js';
import { randomBytes } from './random.js';

export function bytesToBigInt(bytes: Uint8Array): bigint {
  return bytes.length === 0 ? 0n : BigInt('0x' + toHex(bytes));
}

/** Big-endian, left-padded to exactly `length` bytes. Throws if the value does not fit. */
export function bigIntToBytes(value: bigint, length: number): Uint8Array {
  if (value < 0n) throw new Error('Value is negative');
  const hex = value.toString(16).padStart(2 * length, '0');
  if (hex.length > 2 * length) throw new Error('Value does not fit');
  return fromHex(hex);
}

export function bitLength(value: bigint): number {
  return value === 0n ? 0 : value.toString(2).length;
}

/** Remainder in the range 0 to m - 1, also for negative values. */
export function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r < 0n ? r + m : r;
}

/** base^exponent mod modulus, reading the exponent in 5-bit windows. */
export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= 0n) throw new Error('Modulus must be positive');
  if (exponent < 0n) throw new Error('Exponent must not be negative');
  if (modulus === 1n) return 0n;
  const b = mod(base, modulus);

  const bits = exponent.toString(2);
  if (bits.length <= 32) {
    // Short exponents such as 65537 do not repay the cost of a table.
    let result = 1n;
    for (const bit of bits) {
      result = (result * result) % modulus;
      if (bit === '1') result = (result * b) % modulus;
    }
    return result;
  }

  const table = [1n];
  for (let i = 1; i < 32; i++) table.push((table[i - 1] * b) % modulus);
  const padded = bits.padStart(Math.ceil(bits.length / 5) * 5, '0');
  let result = 1n;
  for (let at = 0; at < padded.length; at += 5) {
    for (let i = 0; i < 5; i++) result = (result * result) % modulus;
    // Multiplies even when the window is zero, so the sequence of operations is always the same.
    result = (result * table[parseInt(padded.slice(at, at + 5), 2)]) % modulus;
  }
  return result;
}

/** Inverse of a modulo m by the extended Euclidean algorithm. Throws if there is none. */
export function modInv(a: bigint, m: bigint): bigint {
  if (m <= 1n) throw new Error('Modulus must be greater than 1');
  let [r0, r1] = [m, mod(a, m)];
  let [t0, t1] = [0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [t0, t1] = [t1, t0 - q * t1];
  }
  if (r0 !== 1n) throw new Error('Value is not invertible');
  return mod(t0, m);
}

/** Uniform in [min, max). Out-of-range draws are thrown away, so there is no modulo bias. */
export function randomInRange(min: bigint, max: bigint): bigint {
  if (max <= min) throw new Error('Empty range');
  const span = max - min;
  const bits = bitLength(span - 1n);
  const length = Math.ceil(bits / 8);
  const excess = BigInt(8 * length - bits);
  for (;;) {
    const candidate = bytesToBigInt(randomBytes(length)) >> excess;
    if (candidate < span) return min + candidate;
  }
}

const SMALL_PRIMES: bigint[] = [];
for (let n = 2; n < 2000; n++) {
  if (SMALL_PRIMES.every((p) => n % Number(p) !== 0)) SMALL_PRIMES.push(BigInt(n));
}

/**
 * Miller-Rabin with random bases, after trial division by small primes. A composite passes with
 * probability at most 4^-rounds, whoever chose it.
 */
export function isProbablePrime(n: bigint, rounds = 40): boolean {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  // n - 1 = d * 2^s with d odd
  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s++;
  }
  nextBase: for (let round = 0; round < rounds; round++) {
    let x = modPow(randomInRange(2n, n - 1n), d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let i = 1; i < s; i++) {
      x = (x * x) % n;
      if (x === n - 1n) continue nextBase;
    }
    return false;
  }
  return true;
}

/** A random prime of exactly `bits` bits with its top two bits set. */
export function randomPrime(bits: number): bigint {
  if (!Number.isSafeInteger(bits) || bits < 16) throw new Error('Prime is too small');
  const top = 3n << BigInt(bits - 2);
  for (;;) {
    const candidate = top | randomInRange(0n, 1n << BigInt(bits - 2)) | 1n;
    if (isProbablePrime(candidate)) return candidate;
  }
}
