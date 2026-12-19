/** TOTP (RFC 6238) over HOTP (RFC 4226), with the settings authenticator apps expect. */

import { constantTimeEqual, utf8 } from './bytes.js';
import { randomBytes } from './random.js';
import { hmacSha1 } from './sha1.js';

export const TOTP_STEP_SECONDS = 30;
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function hotp(secret: Uint8Array, counter: number, digits = 6): string {
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error('Invalid counter');
  const message = new Uint8Array(8);
  new DataView(message.buffer).setBigUint64(0, BigInt(counter));
  const mac = hmacSha1(secret, message);
  // Dynamic truncation: the last four bits choose which 31 bits become the code.
  const value = new DataView(mac.buffer).getUint32(mac[19] & 0x0f) & 0x7fffffff;
  return String(value % 10 ** digits).padStart(digits, '0');
}

export function totp(secret: Uint8Array, unixSeconds: number, digits = 6): string {
  return hotp(secret, Math.floor(unixSeconds / TOTP_STEP_SECONDS), digits);
}

/**
 * Returns the time step that matched, or null. Allows one step of clock drift each way.
 *
 * The caller must store the returned step and pass it as `lastUsedStep` next time, so that a code
 * that has been used, or an older one, is refused (RFC 6238, section 5.2).
 */
export function verifyTotp(
  secret: Uint8Array,
  code: string,
  unixSeconds: number,
  lastUsedStep = -1,
): number | null {
  if (!/^[0-9]{6}$/.test(code)) return null;
  const given = utf8(code);
  const now = Math.floor(unixSeconds / TOTP_STEP_SECONDS);
  let matched: number | null = null;
  for (let step = Math.max(0, now - 1); step <= now + 1; step++) {
    if (constantTimeEqual(utf8(hotp(secret, step)), given) && step > lastUsedStep) matched = step;
  }
  return matched;
}

/** 160 bits, the length RFC 4226 recommends. */
export function generateTotpSecret(): Uint8Array {
  return randomBytes(20);
}

/** RFC 4648 Base32 without padding, as authenticator apps expect. */
export function base32Encode(data: Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of data) {
    buffer = ((buffer << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32[(buffer >>> bits) & 31];
    }
  }
  return bits > 0 ? out + BASE32[(buffer << (5 - bits)) & 31] : out;
}

/** The URI shown as a QR code when 2FA is set up. */
export function totpUri(secret: Uint8Array, issuer: string, account: string): string {
  const name = encodeURIComponent(issuer);
  return (
    `otpauth://totp/${name}:${encodeURIComponent(account)}?secret=${base32Encode(secret)}` +
    `&issuer=${name}&algorithm=SHA1&digits=6&period=${TOTP_STEP_SECONDS}`
  );
}
