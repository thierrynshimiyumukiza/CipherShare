import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, toBase64 } from '@ciphershare/crypto';
import { newId } from '@ciphershare/protocol';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Browser, type System, startSystem } from './helpers.js';

let sys: System;
let alice: Browser;
let bob: Browser;
let carol: Browser;

const text = { title: 'Project plan', message: 'Meet at the library at six.' };
const file = { name: 'plan.bin', type: 'application/octet-stream', data: randomBytes(2000) };
const stored = () => readdirSync(sys.config.uploadDir);

beforeAll(async () => {
  sys = await startSystem();
  const join = async (name: string) => {
    const b = sys.browser();
    await b.register(name);
    await b.login(name);
    return b;
  };
  [alice, bob, carol] = [await join('alice'), await join('bob'), await join('carol')];
});
afterAll(() => sys.stop());

describe('T3 and T5: create, view and edit', () => {
  it('gives the recipient the same text and an identical file', async () => {
    const { shareId } = await alice.createPost(text, ['bob'], file);
    expect(shareId).toMatch(/^[0-9a-f]{32}$/);
    expect(await bob.readPost(shareId)).toMatchObject(text);
    expect(await bob.readFile(shareId)).toEqual(file);
    expect(await alice.readFile(shareId)).toEqual(file);
    expect((await bob.readPost(shareId)).post.recipients).toBeNull();

    for (const name of stored()) {
      const bytes = readFileSync(join(sys.config.uploadDir, name));
      expect(bytes.includes(Buffer.from(file.data.subarray(0, 32)))).toBe(false);
    }
    const rows = await sys.db.query('SELECT title, message, file_meta FROM post_access');
    for (const row of rows) {
      for (const value of Object.values(row) as Uint8Array[]) {
        expect(Buffer.from(value).includes('lan')).toBe(false);
      }
    }
  });

  it('edits text without sending the file again, and changes recipients', async () => {
    const { id, shareId, fileId } = await alice.createPost(text, ['bob'], file);
    const files = stored();
    const edited = { title: 'New plan', message: 'Meet at seven.' };
    const settings = { fileId, expiresAt: null, maxDownloads: null };

    await alice.ok('PUT', `/posts/${id}`, {
      revision: 1,
      ...settings,
      copies: await alice.copies(id, 2, edited, ['bob'], fileId),
    });
    expect(await bob.readPost(shareId)).toMatchObject(edited);
    expect(await bob.readFile(shareId)).toEqual(file);
    expect(stored()).toEqual(files);

    // An edit based on an old version is refused, so it cannot undo another one.
    const stale = { revision: 1, ...settings, copies: await alice.copies(id, 2, text, [], fileId) };
    expect((await alice.call('PUT', `/posts/${id}`, stale)).body.code).toBe('edited');

    // Carol replaces Bob, and needs her own copy of the file.
    const copies = (f?: typeof file) =>
      alice.copies(id, 3, edited, ['carol'], fileId, f, ['carol']);
    const body = { revision: 2, ...settings };
    const missing = await alice.call('PUT', `/posts/${id}`, { ...body, copies: await copies() });
    expect(missing.status).toBe(400);
    await alice.ok('PUT', `/posts/${id}`, { ...body, copies: await copies(file) });
    expect(await carol.readFile(shareId)).toEqual(file);
    expect((await bob.call('GET', `/posts/${shareId}`)).status).toBe(403);
    expect(stored()).toHaveLength(files.length);
  });

  it('lets only the owner edit or delete, and deletes the ciphertext', async () => {
    const before = stored().length;
    const { id, shareId } = await alice.createPost(text, ['bob'], file);
    expect(stored()).toHaveLength(before + 2);
    const copies = await bob.copies(id, 2, text, [], null);
    const edit = { revision: 1, fileId: null, expiresAt: null, maxDownloads: null, copies };
    expect((await bob.call('PUT', `/posts/${id}`, edit)).status).toBe(403);
    expect((await bob.call('DELETE', `/posts/${id}`)).status).toBe(403);
    await alice.ok('DELETE', `/posts/${id}`);
    expect((await bob.call('GET', `/posts/${shareId}`)).status).toBe(404);
    expect(stored()).toHaveLength(before);
  });

  it('refuses bad uploads and leaves nothing behind (NFR-04)', async () => {
    const before = stored().length;
    const id = newId();
    const fileId = newId();
    const good = await alice.copies(id, 1, text, ['bob'], fileId, file);
    const send = (change: object) =>
      alice.call('POST', '/posts', {
        id,
        fileId,
        expiresAt: null,
        maxDownloads: null,
        copies: good,
        ...change,
      });
    const count = async () => (await sys.db.query('SELECT 1 FROM posts')).length;
    const posts = await count();
    const [mine, theirs] = good;
    for (const change of [
      { copies: [theirs] },
      { copies: [mine, mine] },
      { copies: [mine, { ...theirs, file: null }] },
      { copies: [mine, { ...theirs, recipientId: newId() }] },
      { copies: [mine, ...Array.from({ length: 6 }, () => theirs)] },
      { expiresAt: new Date(0).toISOString() },
      { copies: [mine, { ...theirs, title: toBase64(new Uint8Array(5000)) }] },
    ]) {
      expect((await send(change)).status).toBe(400);
    }
    const wrongKey = { copies: [mine, { ...theirs, keyVersion: 9 }] };
    expect((await send(wrongKey)).status).toBe(409);
    expect(await count()).toBe(posts);
    expect(stored()).toHaveLength(before);
  });
});

describe('T6: access', () => {
  it('refuses anyone who is not listed or not logged in', async () => {
    const { shareId } = await alice.createPost(text, ['bob'], file);
    const refused = await carol.call('GET', `/posts/${shareId}`);
    expect(refused).toMatchObject({ status: 403, body: { code: 'not_recipient' } });
    expect((await carol.call('POST', `/posts/${shareId}/download`)).status).toBe(403);
    expect((await sys.browser().call('GET', `/posts/${shareId}`)).status).toBe(401);
    expect((await bob.call('GET', '/posts/' + '0'.repeat(32))).status).toBe(404);
    const list = (await carol.ok('GET', '/posts')).posts;
    expect(list.some((p: { shareId: string }) => p.shareId === shareId)).toBe(false);
  });
});

describe('T7: integrity', () => {
  it('refuses a stored record or file with one changed byte', async () => {
    const { id, shareId } = await alice.createPost(text, ['bob'], file);
    const status = async () => (await bob.call('GET', `/posts/${shareId}`)).body.code;
    const flip = (table: string, column: string, where: string) =>
      sys.db.query(
        `UPDATE ${table} SET ${column} = set_byte(${column}, 40, get_byte(${column}, 40) # 1)
         WHERE ${where}`,
      );
    const copy = `post_id = '${id}' AND recipient_id = '${bob.id}'`;

    await flip('post_access', 'title', copy);
    expect(await status()).toBe('integrity');
    expect((await bob.ok('GET', '/posts')).rejected).toBe(1);
    await flip('post_access', 'title', copy);
    expect(await status()).toBeUndefined();

    // Raising the limit in the database is also noticed.
    await sys.db.query(`UPDATE posts SET max_downloads = 999 WHERE id = '${id}'`);
    expect(await status()).toBe('integrity');
    await sys.db.query(`UPDATE posts SET max_downloads = NULL WHERE id = '${id}'`);

    const [row] = await sys.db.query(`SELECT file_path FROM post_access WHERE ${copy}`);
    const path = join(sys.config.uploadDir, row.file_path);
    const bytes = readFileSync(path);
    bytes[500] ^= 1;
    writeFileSync(path, bytes);
    expect((await bob.call('POST', `/posts/${shareId}/download`)).body.code).toBe('integrity');
    const [post] = await sys.db.query(`SELECT download_count FROM posts WHERE id = '${id}'`);
    expect(post.download_count).toBe(0);
  });

  it('refuses a profile moved from another user', async () => {
    await sys.db.query(
      `UPDATE users SET profile = (SELECT profile FROM users WHERE id = '${bob.id}')
       WHERE id = '${carol.id}'`,
    );
    expect((await carol.call('GET', '/account/me')).body.code).toBe('integrity');
  });
});

describe('T11: expiry and download limit', () => {
  it('refuses retrieval after the expiry date, except to the owner', async () => {
    const expiresAt = new Date(sys.now().getTime() + 60_000).toISOString();
    const { shareId } = await alice.createPost(text, ['bob'], file, { expiresAt });
    expect(await bob.readPost(shareId)).toMatchObject(text);
    sys.advance(61_000);
    expect((await bob.call('GET', `/posts/${shareId}`)).body.code).toBe('expired');
    expect((await bob.call('POST', `/posts/${shareId}/download`)).body.code).toBe('expired');
    const listed = (await bob.ok('GET', '/posts')).posts.find(
      (p: { shareId: string }) => p.shareId === shareId,
    );
    expect(listed).toMatchObject({ expired: true, copy: null });
    expect(await alice.readPost(shareId)).toMatchObject(text);
  });

  it('allows exactly the limit when downloads arrive together', async () => {
    const { shareId } = await alice.createPost(text, ['bob'], file, { maxDownloads: 3 });
    const tries = Array.from({ length: 8 }, () => bob.call('POST', `/posts/${shareId}/download`));
    const statuses = (await Promise.all(tries)).map((r) => r.status).sort();
    expect(statuses).toEqual([200, 200, 200, 410, 410, 410, 410, 410]);
    expect((await alice.call('POST', `/posts/${shareId}/download`)).status).toBe(200);
  });
});
