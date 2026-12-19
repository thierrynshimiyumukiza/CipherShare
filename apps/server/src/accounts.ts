import {
  constantTimeEqual,
  decodePoint,
  decodeRsaPublicKey,
  pbkdf2Sha256,
  randomBytes,
  sealedSize,
} from '@ciphershare/crypto';
import { PASSWORD_ITERATIONS, newId } from '@ciphershare/protocol';
import { z } from 'zod';
import { AppError } from './errors.js';
import { bytes } from './http.js';
import type { Services } from './services.js';
import type { Rows } from './tables.js';

/** Low, because the login value already cost 600,000 iterations. See docs/PERFORMANCE.md. */
const SERVER_ITERATIONS = 10_000;
const PRIVATE_KEYS_SIZE = sealedSize('ecc', 256 + 32);

export const usernameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^[a-z0-9_]{3,30}$/);

export const profileSchema = z.object({
  email: z.string().trim().toLowerCase().max(200).pipe(z.email()),
  contact: z
    .string()
    .trim()
    .regex(/^\+?[0-9 ()-]{6,25}$/),
  bio: z.string().trim().max(300).default(''),
});

const valid = (check: (value: Uint8Array) => unknown) => (value: Uint8Array) => {
  try {
    check(value);
    return true;
  } catch {
    return false;
  }
};

export const publicKeysSchema = {
  rsaPublic: bytes(256).refine(valid(decodeRsaPublicKey)),
  eccPublic: bytes(33).refine(valid(decodePoint)),
  privateKeys: bytes(PRIVATE_KEYS_SIZE),
};

export const passwordSchema = {
  salt: bytes(16),
  iterations: z.number().int().min(PASSWORD_ITERATIONS).max(5_000_000),
  loginValue: bytes(32),
};

export const registerSchema = profileSchema.extend({
  username: usernameSchema,
  ...passwordSchema,
  ...publicKeysSchema,
});

export function hashLoginValue(loginValue: Uint8Array): {
  password_salt: Uint8Array;
  password_iterations: number;
  password_hash: Uint8Array;
} {
  const salt = randomBytes(16);
  return {
    password_salt: salt,
    password_iterations: SERVER_ITERATIONS,
    password_hash: pbkdf2Sha256(loginValue, salt, SERVER_ITERATIONS, 32),
  };
}

/** Does the same work when the user does not exist, so timing does not reveal it. */
export function checkLoginValue(user: Rows['users'] | undefined, loginValue: Uint8Array): boolean {
  const salt = user?.password_salt ?? new Uint8Array(16);
  const hash = pbkdf2Sha256(loginValue, salt, user?.password_iterations ?? SERVER_ITERATIONS, 32);
  return constantTimeEqual(hash, user?.password_hash ?? new Uint8Array(32)) && user !== undefined;
}

export async function createUser(
  s: Services,
  input: z.output<typeof registerSchema>,
  role: 'user' | 'admin' = 'user',
): Promise<string> {
  const id = newId();
  const now = s.now();
  const { username, email, contact, bio } = input;
  await s.db.transaction(async (tx) => {
    const created = await s.records.insert(
      tx,
      'users',
      {
        id,
        username_tag: s.keys.current.lookupTag('username', username),
        email_tag: s.keys.current.lookupTag('email', email),
        profile: s.sealProfile(id, { username, email, contact, bio }),
        auth_salt: input.salt,
        auth_iterations: input.iterations,
        ...hashLoginValue(input.loginValue),
        role,
        status: 'active',
        totp_secret: null,
        totp_enabled: false,
        totp_last_step: -1,
        created_at: now,
      },
      { ifNew: true },
    );
    if (!created) {
      throw new AppError(409, 'taken', 'That username or email address is already registered.');
    }
    await s.records.insert(tx, 'user_keys', {
      user_id: id,
      version: 1,
      active: true,
      rsa_public: input.rsaPublic,
      ecc_public: input.eccPublic,
      private_keys: input.privateKeys,
      created_at: now,
    });
  });
  await s.audit({ action: 'account.created', userId: id, detail: { role } });
  return id;
}
