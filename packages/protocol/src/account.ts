/**
 * What the browser does with the password and the user's private keys (SRS 4.4).
 * The server never sees the password, the unlocking key or an open private key.
 */

import {
  type EccKeyPair,
  type RsaPrivateKey,
  concatBytes,
  decodeEccPrivateKey,
  decodeRsaPrivateKey,
  deriveEccKey,
  eccOpen,
  eccSeal,
  encodeEccPrivateKey,
  encodeFields,
  encodePoint,
  encodeRsaPrivateKey,
  encodeRsaPublicKey,
  generateEccKey,
  generateRsaKey,
  hkdfExpand,
  pbkdf2Sha256,
  randomBytes,
  sha256,
  toHex,
  utf8,
} from '@ciphershare/crypto';

export const PASSWORD_ITERATIONS = 600_000;
const MAX_ITERATIONS = 5_000_000;
export const PASSWORD_MIN_LENGTH = 10;
const RSA_PRIVATE_SIZE = 256;

export interface PasswordKeys {
  /** Sent to the server in place of the password. */
  loginValue: Uint8Array;
  /** Opens the stored private keys. */
  unlock: EccKeyPair;
  /** Detects changes to the stored private keys (R-02). */
  macKey: Uint8Array;
}

export function newPasswordSalt(): Uint8Array {
  return randomBytes(16);
}

/** Slow on purpose: about a second. */
export function derivePasswordKeys(
  password: string,
  salt: Uint8Array,
  iterations = PASSWORD_ITERATIONS,
): PasswordKeys {
  // The server supplies these values at login. It must not be able to make the hash cheap.
  if (iterations < PASSWORD_ITERATIONS || iterations > MAX_ITERATIONS || salt.length !== 16) {
    throw new Error('The server sent unsafe password settings');
  }
  const stretched = pbkdf2Sha256(utf8(password.normalize('NFKC')), salt, iterations, 32);
  return {
    loginValue: hkdfExpand(stretched, utf8('ciphershare/login'), 32),
    unlock: deriveEccKey(stretched, 'ciphershare/unlock'),
    macKey: hkdfExpand(stretched, utf8('ciphershare/private-key-mac'), 32),
  };
}

export interface UserKeys {
  version: number;
  rsa: RsaPrivateKey;
  ecc: EccKeyPair;
}

export function generateUserKeys(version: number): UserKeys {
  return { version, rsa: generateRsaKey(), ecc: generateEccKey() };
}

export function encodePublicKeys(keys: UserKeys): { rsaPublic: Uint8Array; eccPublic: Uint8Array } {
  return {
    rsaPublic: encodeRsaPublicKey(keys.rsa),
    eccPublic: encodePoint(keys.ecc.publicKey),
  };
}

function privateKeyContext(username: string, version: number): Uint8Array {
  return encodeFields(utf8('private-keys'), utf8(username), utf8(String(version)));
}

export function sealPrivateKeys(
  password: PasswordKeys,
  username: string,
  keys: UserKeys,
): Uint8Array {
  return eccSeal(
    password.unlock.publicKey,
    password.macKey,
    privateKeyContext(username, keys.version),
    concatBytes(encodeRsaPrivateKey(keys.rsa), encodeEccPrivateKey(keys.ecc)),
  );
}

export function openPrivateKeys(
  password: PasswordKeys,
  username: string,
  version: number,
  sealed: Uint8Array,
): UserKeys {
  const context = privateKeyContext(username, version);
  const bytes = eccOpen(password.unlock.privateKey, password.macKey, context, sealed);
  return {
    version,
    rsa: decodeRsaPrivateKey(bytes.subarray(0, RSA_PRIVATE_SIZE)),
    ecc: decodeEccPrivateKey(bytes.subarray(RSA_PRIVATE_SIZE)),
  };
}

/** A short code two people can compare to be sure the server gave out the right keys (R-10). */
export function keyFingerprint(rsaPublic: Uint8Array, eccPublic: Uint8Array): string {
  const digest = toHex(sha256(encodeFields(rsaPublic, eccPublic))).slice(0, 32);
  return digest.match(/.{4}/g)!.join(' ');
}
