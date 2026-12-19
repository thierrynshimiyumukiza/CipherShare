import {
  base32Encode,
  constantTimeEqual,
  fromBase64,
  generateTotpSecret,
  hmacSha256,
  randomBytes,
  sha256,
  toBase64,
  toHex,
  totpUri,
  utf8,
  verifyTotp,
} from '@ciphershare/crypto';
import { PASSWORD_ITERATIONS } from '@ciphershare/protocol';
import {
  type CookieOptions,
  type Request,
  type RequestHandler,
  type Response,
  Router,
  json,
} from 'express';
import { z } from 'zod';
import {
  checkLoginValue,
  createUser,
  hashLoginValue,
  passwordSchema,
  profileSchema,
  publicKeysSchema,
  registerSchema,
  usernameSchema,
} from './accounts.js';
import { Attempts } from './attempts.js';
import type { Query } from './db.js';
import { AppError, badRequest } from './errors.js';
import { bytes, parse, readCookie, sessionOf } from './http.js';
import type { Services } from './services.js';
import type { Rows } from './tables.js';

const SESSION_COOKIE = 'cs_session';
const CHALLENGE_COOKIE = 'cs_challenge';
const CHALLENGE_MS = 10 * 60_000;
const cookieOptions: CookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: '/',
};
/** Failed logins allowed from one address, across all usernames. */
const MAX_PER_ADDRESS = 50;

const tokenHash = (token: string) => sha256(utf8(token));
/** Follows from the session token, so it needs no storage and ends with the session. */
const csrfToken = (token: string) => toHex(hmacSha256(utf8(token), utf8('csrf')));
const clientHash = (req: Request) => sha256(utf8(req.get('user-agent') ?? ''));
const address = (req: Request) => req.ip ?? 'unknown';

const codeSchema = z.object({ code: z.string().trim().max(20) });

export function authentication(s: Services) {
  const { db, records, config } = s;
  const attempts = new Attempts(s);
  const ipTag = (req: Request) => s.keys.current.lookupTag('ip', address(req));
  const recoveryHash = (userId: string, code: string) => {
    const plain = code.toUpperCase().replace(/[^A-Z2-7]/g, '');
    return s.keys.current.lookupTag('recovery', `${userId}/${plain}`);
  };

  /** Eight codes of 80 bits, written as XXXX-XXXX-XXXX-XXXX. */
  function newRecoveryCodes(): string[] {
    return Array.from({ length: 8 }, () =>
      base32Encode(randomBytes(10)).replace(/(.{4})(?=.)/g, '$1-'),
    );
  }

  async function lockUser(tx: Query, id: string): Promise<Rows['users']> {
    const user = await records.findOne(tx, 'users', 'WHERE id = $1 FOR UPDATE', [id]);
    if (!user || user.status !== 'active') {
      throw new AppError(403, 'disabled', 'This account is disabled.');
    }
    return user;
  }

  /** Checks an authenticator or recovery code and uses it up. Call inside a transaction. */
  async function useSecondFactor(tx: Query, user: Rows['users'], code: string): Promise<boolean> {
    if (!user.totp_secret) return false;
    const secret = fromBase64(
      s.keys.current.openField('users', 'totp_secret', user.id, user.totp_secret),
    );
    const step = verifyTotp(secret, code, s.now().getTime() / 1000, user.totp_last_step);
    if (step !== null) {
      user.totp_last_step = step;
      await records.update(tx, 'users', user);
      return true;
    }
    if (!user.totp_enabled) return false;
    const where = 'WHERE user_id = $1 AND code_hash = $2';
    const params = [user.id, recoveryHash(user.id, code)];
    if (!(await records.findOne(tx, 'recovery_codes', where, params))) return false;
    await tx.query(`DELETE FROM recovery_codes ${where}`, params);
    return true;
  }

  async function startSession(tx: Query, req: Request, userId: string): Promise<string> {
    const token = toHex(randomBytes(32));
    const now = s.now();
    await records.insert(tx, 'sessions', {
      token_hash: tokenHash(token),
      user_id: userId,
      client_hash: clientHash(req),
      ip_tag: ipTag(req),
      created_at: now,
      last_seen_at: now,
      expires_at: new Date(now.getTime() + config.sessionMaxMs),
    });
    return token;
  }

  /** Every request except reads must come from our own pages. */
  const checkOrigin: RequestHandler = (req, _res, next) => {
    const safe = req.method === 'GET' || req.method === 'HEAD';
    if (!safe && req.get('origin') !== config.frontendOrigin) {
      throw new AppError(403, 'origin', 'This request did not come from CipherShare.');
    }
    next();
  };

  const requireSession: RequestHandler = async (req, res, next) => {
    const token = readCookie(req, SESSION_COOKIE);
    const signedOut = new AppError(401, 'signed_out', 'Please log in.');
    if (!token) throw signedOut;
    const hash = tokenHash(token);
    const session = await records.findOne(db, 'sessions', 'WHERE token_hash = $1', [hash]);
    if (!session) throw signedOut;

    const now = s.now();
    const end = async (action: string): Promise<never> => {
      await db.query('DELETE FROM sessions WHERE token_hash = $1', [hash]);
      res.clearCookie(SESSION_COOKIE, cookieOptions);
      await s.audit({ action, userId: session.user_id });
      throw new AppError(401, 'signed_out', 'Your session has ended. Please log in again.');
    };
    const idle = now.getTime() - session.last_seen_at.getTime();
    if (now >= session.expires_at || idle > config.sessionIdleMs) await end('session.expired');
    if (!constantTimeEqual(clientHash(req), new Uint8Array(session.client_hash))) {
      await end('session.client_changed');
    }
    const user = await records.findOne(db, 'users', 'WHERE id = $1', [session.user_id]);
    if (!user || user.status !== 'active') return end('session.account_disabled');

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const given = utf8(req.get('x-csrf-token') ?? '');
      if (!constantTimeEqual(given, utf8(csrfToken(token)))) {
        throw new AppError(403, 'csrf', 'This request could not be verified. Reload the page.');
      }
    }
    const moved = !constantTimeEqual(ipTag(req), new Uint8Array(session.ip_tag));
    if (moved) await s.audit({ action: 'session.address_changed', userId: user.id });
    // Once a minute is precise enough and saves a write on every request.
    if (moved || idle > 60_000) {
      session.last_seen_at = now;
      session.ip_tag = ipTag(req);
      await records.update(db, 'sessions', session);
    }
    res.locals.session = { user, session, token };
    next();
  };

  const requireAdmin: RequestHandler = async (req, res, next) => {
    const { user } = sessionOf(res);
    if (user.role !== 'admin') {
      await s.audit({
        action: 'access.denied',
        userId: user.id,
        detail: { method: req.method, path: req.baseUrl + req.path },
      });
      throw new AppError(403, 'forbidden', 'Only an administrator can do this.');
    }
    next();
  };

  const open = Router();
  open.use(json({ limit: '50kb' }));

  open.post('/register', async (req, res) => {
    const input = parse(registerSchema, req.body);
    await createUser(s, input);
    res.status(201).json({ ok: true });
  });

  open.post('/params', async (req, res) => {
    const { username } = parse(z.object({ username: usernameSchema }), req.body);
    const tag = s.keys.current.lookupTag('username', username);
    const user = await records.findOne(db, 'users', 'WHERE username_tag = $1', [tag]);
    // Unknown names get a fake salt that never changes, so this does not reveal who exists (R-04).
    const fake = s.keys.current.lookupTag('fake-salt', username).subarray(0, 16);
    res.json({
      salt: toBase64(new Uint8Array(user?.auth_salt ?? fake)),
      iterations: user?.auth_iterations ?? PASSWORD_ITERATIONS,
    });
  });

  open.post('/login', async (req, res) => {
    const schema = z.object({ username: usernameSchema, loginValue: bytes(32) });
    const { username, loginValue } = parse(schema, req.body);
    await attempts.begin('address', address(req), MAX_PER_ADDRESS);
    await attempts.begin('password', username);

    const tag = s.keys.current.lookupTag('username', username);
    const found = await records.findOne(db, 'users', 'WHERE username_tag = $1', [tag]);
    if (!checkLoginValue(found, loginValue)) {
      await s.audit({
        action: 'login.password_failed',
        userId: found?.id,
        detail: { address: address(req) },
      });
      throw new AppError(401, 'credentials', 'The username or password is wrong.');
    }
    await attempts.succeeded('password', username);
    await attempts.succeeded('address', address(req));

    const token = toHex(randomBytes(32));
    const now = s.now();
    const setup = await db.transaction(async (tx) => {
      const user = await lockUser(tx, found!.id);
      await tx.query('DELETE FROM login_challenges WHERE user_id = $1', [user.id]);
      await records.insert(tx, 'login_challenges', {
        token_hash: tokenHash(token),
        user_id: user.id,
        expires_at: new Date(now.getTime() + CHALLENGE_MS),
      });
      if (user.totp_enabled) return null;
      const secret = generateTotpSecret();
      user.totp_secret = s.keys.current.sealField(
        'users',
        'totp_secret',
        user.id,
        toBase64(secret),
      );
      await records.update(tx, 'users', user);
      return {
        secret: base32Encode(secret),
        uri: totpUri(secret, config.totpIssuer, username),
      };
    });
    res.cookie(CHALLENGE_COOKIE, token, { ...cookieOptions, maxAge: CHALLENGE_MS });
    res.json({ next: setup ? 'setup' : 'code', setup });
  });

  open.post('/verify', async (req, res) => {
    const { code } = parse(codeSchema, req.body);
    const hash = tokenHash(readCookie(req, CHALLENGE_COOKIE) ?? '');
    const where = 'WHERE token_hash = $1';
    const challenge = await records.findOne(db, 'login_challenges', where, [hash]);
    if (!challenge || challenge.expires_at <= s.now()) {
      throw new AppError(401, 'challenge', 'This login has expired. Enter your password again.');
    }
    const userId = challenge.user_id;
    await attempts.begin('code', userId);

    const result = await db.transaction(async (tx) => {
      const user = await lockUser(tx, userId);
      const first = !user.totp_enabled;
      if (!(await useSecondFactor(tx, user, code))) return null;
      // Only one of two simultaneous requests can delete the challenge.
      const used = await tx.query(`DELETE FROM login_challenges ${where} RETURNING user_id`, [
        hash,
      ]);
      if (used.length === 0) return null;
      let recoveryCodes: string[] | null = null;
      if (first) {
        user.totp_enabled = true;
        await records.update(tx, 'users', user);
        recoveryCodes = newRecoveryCodes();
        for (const c of recoveryCodes) {
          const code_hash = recoveryHash(userId, c);
          await records.insert(tx, 'recovery_codes', { user_id: userId, code_hash });
        }
      }
      return { token: await startSession(tx, req, userId), recoveryCodes };
    });
    if (!result) {
      await s.audit({ action: 'login.code_failed', userId, detail: { address: address(req) } });
      throw new AppError(401, 'code', 'That code is wrong or was already used.');
    }
    await attempts.succeeded('code', userId);
    await s.audit({ action: 'login.succeeded', userId, detail: { address: address(req) } });
    res.clearCookie(CHALLENGE_COOKIE, cookieOptions);
    res.cookie(SESSION_COOKIE, result.token, { ...cookieOptions, maxAge: config.sessionMaxMs });
    res.json({ recoveryCodes: result.recoveryCodes });
  });

  const account = Router();
  account.use(json({ limit: '100kb' }));

  async function sendMe(res: Response, user: Rows['users'], token: string) {
    const keys = await records.find(db, 'user_keys', 'WHERE user_id = $1 ORDER BY version', [
      user.id,
    ]);
    res.json({
      id: user.id,
      role: user.role,
      ...s.openProfile(user),
      csrf: csrfToken(token),
      salt: toBase64(user.auth_salt),
      iterations: user.auth_iterations,
      maxFileSize: config.maxFileSize,
      maxRecipients: config.maxRecipients,
      keys: keys.map((k) => ({
        version: k.version,
        active: k.active,
        rsaPublic: toBase64(k.rsa_public),
        eccPublic: toBase64(k.ecc_public),
        privateKeys: toBase64(k.private_keys),
      })),
    });
  }

  account.get('/me', async (_req, res) => {
    const { user, token } = sessionOf(res);
    await sendMe(res, user, token);
  });

  account.put('/me', async (req, res) => {
    const { user: current, token } = sessionOf(res);
    const input = parse(profileSchema, req.body);
    const user = await db.transaction(async (tx) => {
      const row = await lockUser(tx, current.id);
      const email_tag = s.keys.current.lookupTag('email', input.email);
      const [clash] = await tx.query('SELECT 1 FROM users WHERE email_tag = $1 AND id <> $2', [
        email_tag,
        row.id,
      ]);
      if (clash) throw new AppError(409, 'taken', 'That email address is already registered.');
      const { username } = s.openProfile(row);
      const profile = s.sealProfile(row.id, { username, ...input });
      const updated = { ...row, email_tag, profile };
      await records.update(tx, 'users', updated);
      return updated;
    });
    await s.audit({ action: 'profile.updated', userId: user.id });
    await sendMe(res, user, token);
  });

  account.post('/logout', async (_req, res) => {
    const { session, user } = sessionOf(res);
    await db.query('DELETE FROM sessions WHERE token_hash = $1', [session.token_hash]);
    res.clearCookie(SESSION_COOKIE, cookieOptions);
    await s.audit({ action: 'logout', userId: user.id });
    res.json({ ok: true });
  });

  const passwordChangeSchema = z.object({
    currentLoginValue: bytes(32),
    ...codeSchema.shape,
    ...passwordSchema,
    keys: z
      .array(z.object({ version: z.number().int(), privateKeys: publicKeysSchema.privateKeys }))
      .max(50),
  });

  account.post('/password', async (req, res) => {
    const { user: current, session } = sessionOf(res);
    const input = parse(passwordChangeSchema, req.body);
    await attempts.begin('reauth', current.id);
    const ok = await db.transaction(async (tx) => {
      const user = await lockUser(tx, current.id);
      if (!checkLoginValue(user, input.currentLoginValue)) return false;
      if (!(await useSecondFactor(tx, user, input.code))) return false;
      const keys = await records.find(tx, 'user_keys', 'WHERE user_id = $1 FOR UPDATE', [user.id]);
      const renewed = new Map(input.keys.map((k) => [k.version, k.privateKeys]));
      // A key left under the old password could never be opened again.
      if (renewed.size !== keys.length || !keys.every((k) => renewed.has(k.version))) {
        throw badRequest('Your keys have changed. Reload the page and try again.');
      }
      for (const key of keys) key.private_keys = renewed.get(key.version)!;
      await records.updateMany(tx, 'user_keys', keys);
      await records.update(tx, 'users', {
        ...user,
        auth_salt: input.salt,
        auth_iterations: input.iterations,
        ...hashLoginValue(input.loginValue),
      });
      await tx.query('DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2', [
        user.id,
        session.token_hash,
      ]);
      await tx.query('DELETE FROM login_challenges WHERE user_id = $1', [user.id]);
      return true;
    });
    if (!ok) {
      await s.audit({ action: 'password.change_failed', userId: current.id });
      throw new AppError(403, 'reauth', 'The current password or code is wrong.');
    }
    await attempts.succeeded('reauth', current.id);
    await s.audit({ action: 'password.changed', userId: current.id });
    res.json({ ok: true });
  });

  return { open, account, checkOrigin, requireSession, requireAdmin };
}
