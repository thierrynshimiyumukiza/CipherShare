import { randomBytes, toBase64 } from '@ciphershare/crypto';
import {
  encodePublicKeys,
  generateUserKeys,
  openFile,
  openText,
  sealFile,
  sealPrivateKeys,
  sealText,
} from '@ciphershare/protocol';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfig, masterPassphrase } from '../src/config.js';
import { Keyring } from '../src/keyring.js';
import { Services } from '../src/services.js';
import {
  type Browser,
  PASSPHRASE,
  type System,
  decodeAll,
  encodeAll,
  startSystem,
} from './helpers.js';

let sys: System;
let admin: Browser;
let alice: Browser;
let bob: Browser;

const text = { title: 'Secret title', message: 'Secret message' };
const file = { name: 'a.txt', type: 'text/plain', data: randomBytes(700) };

beforeAll(async () => {
  sys = await startSystem();
  admin = await sys.admin();
  const join = async (name: string) => {
    const b = sys.browser();
    await b.register(name);
    await b.login(name);
    return b;
  };
  [alice, bob] = [await join('alice'), await join('bob')];
});
afterAll(() => sys.stop());

describe('T9: administrator functions', () => {
  it('are refused to regular users, and the attempt is logged', async () => {
    for (const [method, path] of [
      ['GET', '/admin/users'],
      ['GET', '/admin/shares'],
      ['GET', '/admin/logs'],
      ['GET', '/admin/system-keys'],
      ['POST', '/admin/system-keys/rotate'],
      ['PUT', `/admin/users/${bob.id}/status`],
      ['DELETE', `/admin/shares/${bob.id}`],
    ]) {
      expect((await alice.call(method, path, method === 'GET' ? undefined : {})).status).toBe(403);
      expect((await sys.browser().call(method, path)).status).toBe(401);
    }
    const { logs } = await admin.ok('GET', '/admin/logs');
    expect(logs).toContainEqual(
      expect.objectContaining({ action: 'access.denied', username: 'alice' }),
    );
  });

  it('cannot read private posts', async () => {
    const { shareId } = await alice.createPost(text, ['bob']);
    expect((await admin.call('GET', `/posts/${shareId}`)).status).toBe(403);
    const everything = JSON.stringify([
      await admin.ok('GET', '/admin/shares'),
      await admin.ok('GET', '/admin/logs'),
    ]);
    expect(everything).not.toContain('Secret');
    expect(everything).not.toContain(shareId);
  });

  it('can disable and restore accounts, but not their own', async () => {
    const carol = sys.browser();
    await carol.register('carol');
    await carol.login('carol');
    const set = (id: string, status: string) =>
      admin.call('PUT', `/admin/users/${id}/status`, { status });
    expect((await set(carol.id, 'disabled')).status).toBe(200);
    expect((await carol.call('GET', '/account/me')).status).toBe(401);
    expect((await sys.browser().passwordStep('carol')).body.code).toBe('disabled');
    expect((await alice.call('POST', '/recipients', { username: 'carol' })).status).toBe(404);
    await set(carol.id, 'active');
    sys.advance(60_000);
    await carol.login('carol');
    expect((await set(admin.id, 'disabled')).body.code).toBe('self');
  });

  it('can remove a share', async () => {
    const { id, shareId } = await alice.createPost(text, ['bob'], file);
    await admin.ok('DELETE', `/admin/shares/${id}`);
    expect((await bob.call('GET', `/posts/${shareId}`)).status).toBe(404);
  });
});

describe('T8: key rotation', () => {
  it('moves a user to new keys, with old posts still readable', async () => {
    const open = await alice.createPost(text, ['bob'], file);
    const limited = await alice.createPost(text, ['bob'], file, { maxDownloads: 1 });
    const old = bob.activeKeys;

    const fresh = generateUserKeys(old.version + 1);
    await bob.ok('POST', '/keys/rotate', {
      version: fresh.version,
      ...encodeAll(encodePublicKeys(fresh)),
      privateKeys: toBase64(sealPrivateKeys(bob.password!, 'bob', fresh)),
    });
    await bob.loadMe();
    expect([...bob.keys.keys()]).toEqual([1, 2]);
    // Nothing has moved yet, as if the browser had been closed. Everything still opens.
    expect(await bob.readFile(open.shareId)).toEqual(file);

    const me = { userId: bob.id, keyVersion: fresh.version, ...encodePublicKeys(fresh) };
    const { copies, staying } = await bob.ok('GET', '/keys/outdated');
    expect(staying).toBe(1);
    for (const copy of copies) {
      const { postId, fileId, revision } = copy;
      const at = { postId, recipientId: bob.id };
      const opened = openText(
        old,
        { ...at, revision },
        decodeAll(copy, ['textKey', 'title', 'message']),
      );
      let moved = null;
      if (fileId) {
        const { bytes } = await bob.call('POST', `/keys/outdated/${postId}/file`);
        const plain = openFile(
          old,
          { ...at, fileId },
          { ...decodeAll(copy, ['fileKey', 'fileMeta']), fileData: bytes },
        );
        moved = encodeAll(sealFile(me, { postId, fileId }, plain));
      }
      await bob.ok('PUT', `/keys/outdated/${postId}`, {
        revision,
        fileId,
        keyVersion: fresh.version,
        ...encodeAll(sealText(me, { postId, revision }, opened)),
        file: moved,
      });
    }
    expect(await bob.readFile(open.shareId)).toEqual(file);
    expect((await bob.readPost(open.shareId)).post.copy.keyVersion).toBe(2);

    // Rotation is not a way around the download limit, and the old key stays while it is needed.
    const [{ id }] = await sys.db.query('SELECT id FROM posts WHERE share_id = $1', [
      limited.shareId,
    ]);
    expect((await bob.call('POST', `/keys/outdated/${id}/file`)).status).toBe(404);
    expect(await bob.ok('POST', '/keys/cleanup')).toEqual({ removed: 0 });
    expect(await bob.readFile(limited.shareId)).toEqual(file);
    await alice.ok('DELETE', `/posts/${id}`);
    expect(await bob.ok('POST', '/keys/cleanup')).toEqual({ removed: 1 });

    const { shareId } = await alice.createPost(text, ['bob'], file);
    expect((await bob.readPost(shareId)).post.copy.keyVersion).toBe(2);
  });

  it('rotates the system keys, and does not bless an altered row', async () => {
    const { shareId } = await alice.createPost(text, ['bob'], file);
    const before = await admin.ok('GET', '/admin/system-keys');
    await sys.db.query("UPDATE users SET role = 'admin' WHERE id = $1", [bob.id]);

    const result = await admin.ok('POST', '/admin/system-keys/rotate');
    expect(result.version).toBe(before.current + 1);
    expect(result.rejected).toBe(1);

    expect((await bob.call('GET', '/account/me')).body.code).toBe('integrity');
    await sys.db.query("UPDATE users SET role = 'user' WHERE id = $1", [bob.id]);
    expect(await bob.loadMe()).toMatchObject({ username: 'bob', role: 'user' });
    expect(await bob.readFile(shareId)).toEqual(file);
    expect(await alice.loadMe()).toMatchObject({ email: 'alice@example.com' });
    const versions = await sys.db.query('SELECT DISTINCT mac_version FROM users WHERE id <> $1', [
      bob.id,
    ]);
    expect(versions).toEqual([{ mac_version: result.version }]);
    sys.advance(60_000);
    await alice.login('alice');

    const { logs } = await admin.ok('GET', '/admin/logs');
    expect(logs.map((l: { action: string }) => l.action)).toContain('integrity.failed');
  });

  it('opens again after a restart, but not with the wrong passphrase or altered keys', async () => {
    const again = await Services.start(sys.config, sys.db, PASSPHRASE);
    expect(again.keys.current.version).toBe(sys.services.keys.current.version);
    const load = (phrase: string) => sys.db.transaction((tx) => Keyring.load(tx, phrase));
    await expect(load('wrong passphrase')).rejects.toThrow('wrong passphrase');
    await sys.db.query(
      "UPDATE system_keys SET sealed = set_byte(sealed, 50, 0) WHERE purpose = 'lookup'",
    );
    await expect(load(PASSPHRASE)).rejects.toThrow('altered keys');
  });
});

describe('configuration', () => {
  it('allows the passphrase in the environment only in development (R-05)', async () => {
    const MASTER_PASSPHRASE = PASSPHRASE;
    const env = (NODE_ENV: string) => ({ NODE_ENV, MASTER_PASSPHRASE }) as NodeJS.ProcessEnv;
    expect(await masterPassphrase(env('development'))).toBe(PASSPHRASE);
    await expect(masterPassphrase(env('production'))).rejects.toThrow('development');
  });

  it('names bad settings without printing their values', () => {
    const env = { DATABASE_URL: 'postgres://secret', PORT: 'hunter2' };
    expect(() => loadConfig(env as never)).toThrow(/^Missing or invalid settings: PORT$/);
  });
});
