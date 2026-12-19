import { toBase64 } from '@ciphershare/crypto';
import {
  PASSWORD_ITERATIONS,
  derivePasswordKeys,
  encodePublicKeys,
  generateUserKeys,
  newPasswordSalt,
  sealPrivateKeys,
} from '@ciphershare/protocol';
import { createUser, registerSchema } from './accounts.js';
import { parse } from './http.js';
import type { Services } from './services.js';

/**
 * Creates the first administrator from ADMIN_EMAIL and ADMIN_PASSWORD, if there is no administrator.
 * This is the only way to get the role, so nobody can register their way into it. The account is made
 * the same way a browser would make it, and 2FA is set up at the first login.
 */
export async function seedAdmin(s: Services, email?: string, password?: string): Promise<boolean> {
  if (!email || !password) return false;
  const admins = await s.records.find(s.db, 'users', "WHERE role = 'admin' LIMIT 1");
  if (admins.length > 0) return false;

  const username = 'admin';
  const salt = newPasswordSalt();
  const secret = derivePasswordKeys(password, salt);
  const keys = generateUserKeys(1);
  const { rsaPublic, eccPublic } = encodePublicKeys(keys);
  const input = {
    username,
    email,
    contact: '000000',
    bio: '',
    salt: toBase64(salt),
    iterations: PASSWORD_ITERATIONS,
    loginValue: toBase64(secret.loginValue),
    rsaPublic: toBase64(rsaPublic),
    eccPublic: toBase64(eccPublic),
    privateKeys: toBase64(sealPrivateKeys(secret, username, keys)),
  };
  await createUser(s, parse(registerSchema, input), 'admin');
  return true;
}
