import { toBase64, utf8 } from '@ciphershare/crypto';
import {
  PASSWORD_ITERATIONS,
  derivePasswordKeys,
  newPasswordSalt,
  sealPrivateKeys,
} from '@ciphershare/protocol';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TABLE_NAMES } from '../src/tables.js';
import { type Browser, PASSWORD, type System, startSystem } from './helpers.js';

let sys: System;
let alice: Browser;

/** Everything in the database as one searchable block of bytes. */
async function dump(): Promise<Buffer> {
  const parts: Buffer[] = [];
  for (const table of [...TABLE_NAMES, 'system_keys']) {
    for (const row of await sys.db.query(`SELECT * FROM ${table}`)) {
      for (const value of Object.values(row)) {
        parts.push(Buffer.from(value instanceof Uint8Array ? value : String(value)));
      }
    }
  }
  return Buffer.concat(parts);
}

beforeAll(async () => {
  sys = await startSystem();
  alice = sys.browser();
  await alice.register('alice', { bio: 'Likes cryptography' });
  await alice.login('alice');
});
afterAll(() => sys.stop());

describe('T1: registration', () => {
  it('stores nothing readable', async () => {
    const data = await dump();
    const secrets = ['alice', 'example.com', '1700', 'Likes crypt', PASSWORD];
    for (const text of secrets) expect(data.includes(text)).toBe(false);
    for (const value of [alice.password!.loginValue, alice.totpSecret!]) {
      expect(data.includes(Buffer.from(value))).toBe(false);
      expect(data.includes(toBase64(value))).toBe(false);
    }
    expect((await alice.loadMe()).bio).toBe('Likes cryptography');
  });

  it('refuses duplicates and weak or malformed input', async () => {
    const other = sys.browser();
    await expect(other.register('alice')).rejects.toThrow('409');
    await expect(other.register('alice2', { email: 'alice@example.com' })).rejects.toThrow('409');
    await expect(other.register('mallory', { iterations: 1000 })).rejects.toThrow('iterations');
    const eccPublic = toBase64(new Uint8Array(33));
    await expect(other.register('mallory', { eccPublic })).rejects.toThrow('eccPublic');
    await expect(other.register('mallory', { role: 'admin' })).resolves.toBeUndefined();
    const b = sys.browser();
    await b.login('mallory');
    expect((await b.loadMe()).role).toBe('user');
  });
});

describe('T2: login', () => {
  it('needs both the password and the code', async () => {
    const b = sys.browser();
    b.totpSecret = alice.totpSecret;
    expect((await b.passwordStep('alice', 'wrong password')).status).toBe(401);
    expect((await b.call('POST', '/auth/verify', { code: alice.code(1) })).status).toBe(401);
    expect((await b.passwordStep('alice')).body).toEqual({ next: 'code', setup: null });
    expect((await b.call('GET', '/account/me')).status).toBe(401);
    const wrong = alice.code(1) === '000000' ? '000001' : '000000';
    expect((await b.call('POST', '/auth/verify', { code: wrong })).status).toBe(401);
    expect((await b.call('GET', '/account/me')).status).toBe(401);
    expect((await b.call('POST', '/auth/verify', { code: alice.code(1) })).status).toBe(200);
    expect((await b.call('GET', '/account/me')).status).toBe(200);
  });

  it('accepts a code only once', async () => {
    sys.advance(90_000);
    const code = alice.code();
    const first = sys.browser();
    await first.login('alice', PASSWORD, code);
    const second = sys.browser();
    await second.passwordStep('alice');
    expect((await second.call('POST', '/auth/verify', { code })).status).toBe(401);
  });

  it('accepts each recovery code once', async () => {
    const code = alice.recoveryCodes[0];
    expect(alice.recoveryCodes).toHaveLength(8);
    expect(code).toMatch(/^([A-Z2-7]{4}-){3}[A-Z2-7]{4}$/);
    await sys.browser().login('alice', PASSWORD, code.toLowerCase());
    const again = sys.browser();
    await again.passwordStep('alice');
    expect((await again.call('POST', '/auth/verify', { code })).status).toBe(401);
  });

  it('does not reveal whether a username exists', async () => {
    const b = sys.browser();
    const ask = async (username: string) => b.ok('POST', '/auth/params', { username });
    const [known, unknown] = [await ask('alice'), await ask('nobody')];
    expect(Object.keys(unknown)).toEqual(Object.keys(known));
    expect(unknown.salt).toHaveLength(known.salt.length);
    expect(await ask('nobody')).toEqual(unknown);
    const login = (username: string) =>
      b.call('POST', '/auth/login', { username, loginValue: toBase64(new Uint8Array(32)) });
    expect(await login('nobody')).toMatchObject({ status: 401 });
    expect((await login('nobody')).body).toEqual((await login('alice')).body);
  });

  it('blocks after five failures, even when they arrive together', async () => {
    const victim = sys.browser();
    await victim.register('victim');
    const loginValue = toBase64(new Uint8Array(32));
    const tries = Array.from({ length: 8 }, () =>
      sys.browser().call('POST', '/auth/login', { username: 'victim', loginValue }),
    );
    const statuses = (await Promise.all(tries)).map((r) => r.status).sort();
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429, 429, 429]);
    expect((await victim.passwordStep('victim')).body.code).toBe('locked');
    sys.advance(16 * 60_000);
    expect((await victim.passwordStep('victim')).status).toBe(200);
  });
});

describe('T4: profile', () => {
  it('updates are stored encrypted again', async () => {
    await alice.login('alice');
    const read = async () =>
      (await sys.db.query('SELECT profile FROM users WHERE id = $1', [alice.id]))[0].profile;
    const before = await read();
    const changes = { email: 'new@example.org', contact: '01800-111222', bio: 'Hello' };
    const me = await alice.ok('PUT', '/account/me', changes);
    expect(me).toMatchObject({ username: 'alice', ...changes });
    expect(await alice.loadMe()).toMatchObject(changes);
    expect(Buffer.compare(await read(), before)).not.toBe(0);
    expect((await dump()).includes('example.org')).toBe(false);
    const clash = { ...changes, email: 'victim@example.com' };
    expect((await alice.call('PUT', '/account/me', clash)).status).toBe(409);
  });
});

describe('T10: sessions', () => {
  it('sets protected cookies and stores only a hash', async () => {
    sys.advance(60_000);
    const b = sys.browser();
    b.totpSecret = alice.totpSecret;
    await b.passwordStep('alice');
    await b.ok('POST', '/auth/verify', { code: alice.code() });
    const cookie = b.lastSetCookie.find((c) => c.startsWith('cs_session='))!;
    for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict']) expect(cookie).toContain(flag);
    expect((await dump()).includes(b.cookies.get('cs_session')!)).toBe(false);
  });

  const fresh = async (agent?: string) => {
    sys.advance(90_000);
    const b = sys.browser(agent);
    await b.login('alice', PASSWORD, alice.code());
    return b;
  };
  const status = async (b: Browser) => (await b.call('GET', '/account/me')).status;

  it('refuses a token after logout', async () => {
    const b = await fresh();
    const stolen = new Map(b.cookies);
    await b.ok('POST', '/account/logout');
    b.cookies = stolen;
    expect(await status(b)).toBe(401);
  });

  it('ends after inactivity, and after the maximum time despite activity', async () => {
    const idle = await fresh();
    sys.advance(14 * 60_000);
    expect(await status(idle)).toBe(200);
    sys.advance(14 * 60_000);
    expect(await status(idle)).toBe(200);
    sys.advance(16 * 60_000);
    expect(await status(idle)).toBe(401);

    const busy = await fresh();
    let minutes = 0;
    while ((await status(busy)) === 200) {
      sys.advance(10 * 60_000);
      minutes += 10;
    }
    expect(minutes).toBe(8 * 60);
  });

  it('ends when the client changes', async () => {
    const b = await fresh('Firefox');
    b.agent = 'Chrome';
    expect(await status(b)).toBe(401);
    b.agent = 'Firefox';
    expect(await status(b)).toBe(401);
  });

  it('refuses changes without the CSRF token or from another site', async () => {
    const b = await fresh();
    const post = (headers: Record<string, string>) =>
      b.call('POST', '/account/logout', undefined, headers);
    expect((await post({ 'x-csrf-token': '' })).body.code).toBe('csrf');
    expect((await post({ origin: 'https://evil.example' })).body.code).toBe('origin');
    expect((await post({})).status).toBe(200);
  });
});

describe('password change (R-07)', () => {
  it('keeps the keys, ends other sessions and retires the old password', async () => {
    sys.advance(90_000);
    const b = sys.browser();
    b.totpSecret = alice.totpSecret;
    await b.login('alice', PASSWORD, alice.code());
    sys.advance(90_000);
    const other = sys.browser();
    await other.login('alice', PASSWORD, alice.code());
    sys.advance(90_000);

    const salt = newPasswordSalt();
    const next = derivePasswordKeys('a different password', salt);
    const request = {
      currentLoginValue: toBase64(b.password!.loginValue),
      code: alice.code(),
      salt: toBase64(salt),
      iterations: PASSWORD_ITERATIONS,
      loginValue: toBase64(next.loginValue),
      keys: [...b.keys.values()].map((k) => ({
        version: k.version,
        privateKeys: toBase64(sealPrivateKeys(next, 'alice', k)),
      })),
    };
    const bad = { ...request, currentLoginValue: toBase64(utf8('x'.repeat(32))) };
    expect((await b.call('POST', '/account/password', bad)).status).toBe(403);
    expect((await b.call('POST', '/account/password', { ...request, keys: [] })).status).toBe(400);
    const keysBefore = [...b.keys.values()];
    await b.ok('POST', '/account/password', request);

    expect((await other.call('GET', '/account/me')).status).toBe(401);
    expect((await sys.browser().passwordStep('alice')).status).toBe(401);
    sys.advance(90_000);
    const again = sys.browser();
    await again.login('alice', 'a different password', alice.code());
    expect([...again.keys.values()]).toEqual(keysBefore);
  });
});
