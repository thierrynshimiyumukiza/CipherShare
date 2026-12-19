/** The NIST P-256 curve, y^2 = x^3 - 3x + b over a prime field (SP 800-186, section 3.2.1.3). */

import { bigIntToBytes, bytesToBigInt, mod, modInv, modPow, randomInRange } from './bigint.js';
import { concatBytes } from './bytes.js';

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
/** The number of points on the curve. It is prime, so every point except infinity has this order. */
export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_POINT_SIZE = 33;
export const P256_SCALAR_SIZE = 32;

export interface Point {
  x: bigint;
  y: bigint;
}

export const P256_G: Point = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};

/** Jacobian coordinates: x = X/Z^2, y = Y/Z^3. Z = 0 is infinity. Avoids an inversion per step. */
type Jacobian = readonly [X: bigint, Y: bigint, Z: bigint];
const INFINITY: Jacobian = [1n, 1n, 0n];

const toJacobian = ({ x, y }: Point): Jacobian => [x, y, 1n];

/** Returns null for infinity. */
function toAffine([X, Y, Z]: Jacobian): Point | null {
  if (Z === 0n) return null;
  const inverse = modInv(Z, P);
  const square = (inverse * inverse) % P;
  return { x: (X * square) % P, y: (((Y * square) % P) * inverse) % P };
}

function double([X, Y, Z]: Jacobian): Jacobian {
  if (Z === 0n) return INFINITY;
  const delta = (Z * Z) % P;
  const gamma = (Y * Y) % P;
  const beta = (X * gamma) % P;
  const alpha = (3n * (X - delta) * (X + delta)) % P;
  const X3 = mod(alpha * alpha - 8n * beta, P);
  const Y3 = mod(alpha * (4n * beta - X3) - 8n * gamma * gamma, P);
  return [X3, Y3, (2n * Y * Z) % P];
}

function add(a: Jacobian, b: Jacobian): Jacobian {
  const [X1, Y1, Z1] = a;
  const [X2, Y2, Z2] = b;
  if (Z1 === 0n) return b;
  if (Z2 === 0n) return a;
  const Z1Z1 = (Z1 * Z1) % P;
  const Z2Z2 = (Z2 * Z2) % P;
  const U1 = (X1 * Z2Z2) % P;
  const S1 = (((Y1 * Z2) % P) * Z2Z2) % P;
  const H = mod(X2 * Z1Z1 - U1, P);
  const R = mod(((Y2 * Z1) % P) * Z1Z1 - S1, P);
  // Same x: either the same point, or opposite points whose sum is infinity.
  if (H === 0n) return R === 0n ? double(a) : INFINITY;
  const HH = (H * H) % P;
  const HHH = (H * HH) % P;
  const V = (U1 * HH) % P;
  const X3 = mod(R * R - HHH - 2n * V, P);
  return [X3, mod(R * (V - X3) - S1 * HHH, P), (((Z1 * Z2) % P) * H) % P];
}

/** 0, 1, 2 ... 15 times the point. */
function multiples(point: Jacobian): Jacobian[] {
  const table = [INFINITY, point];
  for (let i = 2; i < 16; i++) table.push(add(table[i - 1], point));
  return table;
}

function scalarDigits(k: bigint): number[] {
  if (k < 0n || k >= P256_ORDER) throw new Error('Scalar out of range');
  return Array.from(k.toString(16).padStart(64, '0'), (digit) => parseInt(digit, 16));
}

/** k times any point. Null means infinity. */
export function multiply(point: Point, k: bigint): Point | null {
  const digits = scalarDigits(k);
  const table = multiples(toJacobian(point));
  let result = INFINITY;
  for (const digit of digits) {
    result = double(double(double(double(result))));
    result = add(result, table[digit]);
  }
  return toAffine(result);
}

let baseTables: Jacobian[][] | undefined;

/** k times G. Uses stored multiples of G, built on first use, so it needs no doubling. */
export function multiplyBase(k: bigint): Point | null {
  const digits = scalarDigits(k);
  if (!baseTables) {
    baseTables = [];
    let power = toJacobian(P256_G);
    for (let i = 0; i < 64; i++) {
      baseTables.push(multiples(power));
      power = double(double(double(double(power))));
    }
  }
  let result = INFINITY;
  for (let i = 0; i < 64; i++) result = add(result, baseTables[i][digits[63 - i]]);
  return toAffine(result);
}

/** Null means infinity. */
export function addPoints(a: Point, b: Point): Point | null {
  return toAffine(add(toJacobian(a), toJacobian(b)));
}

export function negate({ x, y }: Point): Point {
  return { x, y: mod(-y, P) };
}

export function isOnCurve({ x, y }: Point): boolean {
  if (x < 0n || x >= P || y < 0n || y >= P) return false;
  return mod(y * y - (x * x * x - 3n * x + B), P) === 0n;
}

/** The point with this x and an even or odd y, or null if no point has this x. */
export function pointFromX(x: bigint, oddY: boolean): Point | null {
  if (x < 0n || x >= P) return null;
  const square = mod(x * x * x - 3n * x + B, P);
  // P = 3 mod 4, so a square root, when there is one, is this power.
  const root = modPow(square, (P + 1n) / 4n, P);
  if ((root * root) % P !== square) return null;
  return { x, y: (root & 1n) === (oddY ? 1n : 0n) ? root : P - root };
}

/** SEC 1 compressed form: 0x02 or 0x03 for the parity of y, then x. */
export function encodePoint({ x, y }: Point): Uint8Array {
  return concatBytes(Uint8Array.of(y & 1n ? 3 : 2), bigIntToBytes(x, 32));
}

/**
 * Throws unless the bytes are a point on the curve. This stops invalid-curve attacks, where a point
 * from a weaker curve is sent to extract the private key.
 */
export function decodePoint(bytes: Uint8Array): Point {
  if (bytes.length === P256_POINT_SIZE && (bytes[0] === 2 || bytes[0] === 3)) {
    const point = pointFromX(bytesToBigInt(bytes.subarray(1)), bytes[0] === 3);
    if (point) return point;
  }
  throw new Error('Invalid curve point');
}

export interface EccKeyPair {
  privateKey: bigint;
  publicKey: Point;
}

/** Rebuilds the pair from a private scalar, for example one derived from a password. */
export function eccKeyPair(privateKey: bigint): EccKeyPair {
  const publicKey = multiplyBase(privateKey);
  if (!publicKey) throw new Error('Scalar out of range');
  return { privateKey, publicKey };
}

export function generateEccKey(): EccKeyPair {
  return eccKeyPair(randomInRange(1n, P256_ORDER));
}
