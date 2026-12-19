import { randomBytes, sealedSize, sha256, toBase64, toHex } from '@ciphershare/crypto';
import { MAX_MESSAGE_BYTES, MAX_TITLE_BYTES } from '@ciphershare/protocol';
import { Router, json } from 'express';
import { z } from 'zod';
import { usernameSchema } from './accounts.js';
import type { Config } from './config.js';
import type { Query } from './db.js';
import { AppError, TamperError, badRequest, notFound } from './errors.js';
import type { FileStore } from './files.js';
import { bytes, parse, sessionOf, uuid } from './http.js';
import type { Services } from './services.js';
import type { Rows } from './tables.js';

const WRAPPED_KEY = 132;
const smallest = sealedSize('ecc', 0);

export const copySchemas = (config: Config) => {
  const text = {
    textKey: bytes(WRAPPED_KEY),
    title: bytes(smallest, sealedSize('ecc', MAX_TITLE_BYTES)),
    message: bytes(smallest, sealedSize('ecc', MAX_MESSAGE_BYTES)),
  };
  const file = z.object({
    fileKey: bytes(WRAPPED_KEY),
    fileMeta: bytes(smallest, sealedSize('ecc', 1000)),
    fileData: bytes(sealedSize('rsa', 0), sealedSize('rsa', config.maxFileSize)),
  });
  return { text, file };
};

/** Large enough for one sealed file per person, in base64. */
export const uploadLimit = (config: Config) =>
  Math.ceil((sealedSize('rsa', config.maxFileSize) * 4) / 3) * (config.maxRecipients + 1) + 500_000;

/** What the recipient's browser needs to open the text. The file itself is a separate download. */
export function copyJson(row: Rows['post_access']) {
  const optional = (value: Uint8Array | null) => (value ? toBase64(value) : null);
  return {
    recipientId: row.recipient_id,
    keyVersion: row.key_version,
    revision: row.revision,
    textKey: toBase64(row.text_key),
    title: toBase64(row.title),
    message: toBase64(row.message),
    fileId: row.file_id,
    fileKey: optional(row.file_key),
    fileMeta: optional(row.file_meta),
  };
}

export const isExpired = (post: Rows['posts'], now: Date) =>
  post.expires_at !== null && post.expires_at <= now;

type SavedFiles = Map<string, { path: string; digest: Uint8Array }>;

export function posts(s: Services, files: FileStore) {
  const { db, records, config } = s;
  const { text, file } = copySchemas(config);

  const copySchema = z.object({
    recipientId: uuid,
    keyVersion: z.number().int(),
    ...text,
    file: file.nullish(),
  });
  type Copy = z.output<typeof copySchema>;
  const settings = {
    fileId: uuid.nullable(),
    expiresAt: z.iso
      .datetime()
      .transform((t) => new Date(t))
      .nullable(),
    maxDownloads: z.number().int().min(1).max(10_000).nullable(),
    copies: z
      .array(copySchema)
      .min(1)
      .max(config.maxRecipients + 1),
  };
  const createSchema = z.object({ id: uuid, ...settings });
  const editSchema = z.object({ revision: z.number().int(), ...settings });

  async function publicKeys(q: Query, userIds: string[], lock = '') {
    const where = `WHERE active AND user_id = ANY($1)${lock}`;
    const keys = await records.find(q, 'user_keys', where, [userIds]);
    return new Map(keys.map((k) => [k.user_id, k]));
  }

  /** Call before saving files: a repeated recipient would leave a file that nothing refers to. */
  function checkRecipients(ownerId: string, copies: Copy[]) {
    const ids = copies.map((c) => c.recipientId);
    if (new Set(ids).size !== ids.length || !ids.includes(ownerId)) {
      throw badRequest('The recipient list is invalid.');
    }
  }

  async function checkKeys(tx: Query, copies: Copy[]) {
    const ids = copies.map((c) => c.recipientId);
    // The lock stops a recipient from retiring this key before the post is saved.
    const keys = await publicKeys(tx, ids, ' FOR SHARE');
    for (const copy of copies) {
      const key = keys.get(copy.recipientId);
      if (!key) throw badRequest('A recipient no longer exists.');
      if (key.version !== copy.keyVersion) {
        throw new AppError(409, 'keys_changed', 'A recipient has new keys. Please try again.');
      }
    }
  }

  function checkSettings(
    input: { expiresAt: Date | null; maxDownloads: number | null; fileId: string | null },
    previousExpiry: Date | null = null,
  ) {
    // An unchanged past date is allowed, so that an expired post can still be edited.
    const changed = input.expiresAt?.getTime() !== previousExpiry?.getTime();
    if (input.expiresAt && changed && input.expiresAt <= s.now()) {
      throw badRequest('The expiry date must be in the future.');
    }
    if (input.maxDownloads !== null && input.fileId === null) {
      throw badRequest('A download limit needs an attached file.');
    }
  }

  /** Saves new files first. They are deleted again unless `run` commits. */
  async function withFiles<T>(copies: Copy[], run: (saved: SavedFiles) => Promise<T>): Promise<T> {
    const saved: SavedFiles = new Map();
    try {
      for (const { recipientId, file: f } of copies) {
        if (!f) continue;
        saved.set(recipientId, { path: await files.save(f.fileData), digest: sha256(f.fileData) });
      }
      return await run(saved);
    } catch (error) {
      await files.remove([...saved.values()].map((f) => f.path));
      throw error;
    }
  }

  function accessRow(
    postId: string,
    revision: number,
    fileId: string | null,
    copy: Copy,
    saved: SavedFiles,
  ): Rows['post_access'] {
    const stored = saved.get(copy.recipientId);
    return {
      post_id: postId,
      recipient_id: copy.recipientId,
      key_version: copy.keyVersion,
      revision,
      text_key: copy.textKey,
      title: copy.title,
      message: copy.message,
      file_id: stored ? fileId : null,
      file_key: copy.file?.fileKey ?? null,
      file_meta: copy.file?.fileMeta ?? null,
      file_path: stored?.path ?? null,
      file_digest: stored?.digest ?? null,
    };
  }

  async function ownedPost(tx: Query, id: string, userId: string) {
    const post = await records.findOne(tx, 'posts', 'WHERE id = $1 FOR UPDATE', [id]);
    if (!post) throw notFound();
    if (post.owner_id !== userId) {
      throw new AppError(403, 'forbidden', 'Only the owner can change this post.');
    }
    return post;
  }

  /** The caller's copy of a post, or a clear reason why not (FR-12, FR-13, FR-15). */
  async function accessByLink(q: Query, shareId: string, userId: string, lock = '') {
    const post = await records.findOne(q, 'posts', `WHERE share_id = $1${lock}`, [shareId]);
    if (!post) throw notFound();
    const where = 'WHERE post_id = $1 AND recipient_id = $2';
    const access = await records.findOne(q, 'post_access', where, [post.id, userId]);
    if (!access) {
      throw new AppError(403, 'not_recipient', 'This post was not shared with your account.');
    }
    // A copy from another version of the post means someone put an old row back.
    if (access.revision !== post.revision || access.file_id !== post.file_id) {
      s.auditLater({ action: 'integrity.failed', detail: { table: 'post_access' } });
      throw new TamperError('post_access');
    }
    const isOwner = post.owner_id === userId;
    if (!isOwner && isExpired(post, s.now())) {
      throw new AppError(410, 'expired', 'This share has expired.');
    }
    return { post, access, isOwner };
  }

  const summary = (post: Rows['posts']) => ({
    id: post.id,
    shareId: post.share_id,
    ownerId: post.owner_id,
    revision: post.revision,
    fileId: post.file_id,
    expiresAt: post.expires_at,
    maxDownloads: post.max_downloads,
    downloadCount: post.download_count,
    createdAt: post.created_at,
    updatedAt: post.updated_at,
  });

  const recipientJson = (username: string | undefined, key: Rows['user_keys']) => ({
    userId: key.user_id,
    username,
    keyVersion: key.version,
    rsaPublic: toBase64(key.rsa_public),
    eccPublic: toBase64(key.ecc_public),
  });

  const router = Router();
  const body = json({ limit: uploadLimit(config) });

  router.post('/recipients', json(), async (req, res) => {
    const { username } = parse(z.object({ username: usernameSchema }), req.body);
    const tag = s.keys.current.lookupTag('username', username);
    const user = await records.findOne(db, 'users', 'WHERE username_tag = $1', [tag]);
    const key = user?.status === 'active' && (await publicKeys(db, [user.id])).get(user.id);
    if (!key) throw new AppError(404, 'no_user', 'There is no user with that name.');
    res.json(recipientJson(username, key));
  });

  router.get('/posts', async (_req, res) => {
    const { user } = sessionOf(res);
    const mine = await records.findWithRejects(db, 'post_access', 'WHERE recipient_id = $1', [
      user.id,
    ]);
    const copies = new Map(mine.rows.map((a) => [a.post_id, a]));
    const found = await records.findWithRejects(
      db,
      'posts',
      'WHERE id = ANY($1) ORDER BY updated_at DESC',
      [[...copies.keys()]],
    );
    const names = await s.usernamesOf(found.rows.map((p) => p.owner_id));
    res.json({
      // One altered record must not hide all the others.
      rejected: mine.rejected + found.rejected,
      posts: found.rows.map((post) => {
        const expired = isExpired(post, s.now());
        // After expiry a recipient gets no content, not even the title.
        const hidden = expired && post.owner_id !== user.id;
        return {
          ...summary(post),
          owner: names.get(post.owner_id),
          expired,
          copy: hidden ? null : copyJson(copies.get(post.id)!),
        };
      }),
    });
  });

  router.get('/posts/:shareId', async (req, res) => {
    const { user } = sessionOf(res);
    const { post, access, isOwner } = await accessByLink(db, req.params.shareId, user.id);
    let recipients = null;
    if (isOwner) {
      const all = await records.find(db, 'post_access', 'WHERE post_id = $1', [post.id]);
      const ids = all.map((a) => a.recipient_id);
      const names = await s.usernamesOf(ids);
      const keys = await publicKeys(db, ids);
      recipients = ids.flatMap((id) => {
        const key = keys.get(id);
        const copyVersion = all.find((a) => a.recipient_id === id)!.key_version;
        return key ? [{ ...recipientJson(names.get(id), key), copyVersion }] : [];
      });
    }
    const owner = (await s.usernamesOf([post.owner_id])).get(post.owner_id);
    res.json({ ...summary(post), owner, isOwner, copy: copyJson(access), recipients });
  });

  router.post('/posts/:shareId/download', async (req, res) => {
    const { user } = sessionOf(res);
    // The row lock makes simultaneous downloads take turns, so the limit is exact (FR-14).
    const data = await db.transaction(async (tx) => {
      const found = await accessByLink(tx, req.params.shareId, user.id, ' FOR UPDATE');
      const { post, access, isOwner } = found;
      if (!access.file_path || !access.file_digest) {
        throw new AppError(404, 'no_file', 'This post has no file.');
      }
      if (!isOwner) {
        if (post.max_downloads !== null && post.download_count >= post.max_downloads) {
          throw new AppError(410, 'limit', 'The download limit for this file has been reached.');
        }
        await records.update(tx, 'posts', { ...post, download_count: post.download_count + 1 });
      }
      const bytes = await files.read(access.file_path, access.file_digest);
      if (!bytes) {
        s.auditLater({ action: 'integrity.failed', detail: { table: 'files', postId: post.id } });
        throw new TamperError('files');
      }
      const detail = { postId: post.id };
      await s.audit({ action: 'post.downloaded', userId: user.id, detail }, tx);
      return bytes;
    });
    res.type('application/octet-stream').send(Buffer.from(data));
  });

  router.post('/posts', body, async (req, res) => {
    const { user } = sessionOf(res);
    const input = parse(createSchema, req.body);
    checkRecipients(user.id, input.copies);
    if (input.copies.some((c) => Boolean(c.file) !== (input.fileId !== null))) {
      throw badRequest('The file is missing for a recipient.');
    }
    checkSettings(input);
    const now = s.now();
    const shareId = toHex(randomBytes(16));
    await withFiles(input.copies, (saved) =>
      db.transaction(async (tx) => {
        await checkKeys(tx, input.copies);
        const created = await records.insert(
          tx,
          'posts',
          {
            id: input.id,
            share_id: shareId,
            owner_id: user.id,
            revision: 1,
            file_id: input.fileId,
            expires_at: input.expiresAt,
            max_downloads: input.maxDownloads,
            download_count: 0,
            created_at: now,
            updated_at: now,
          },
          { ifNew: true },
        );
        if (!created) throw new AppError(409, 'duplicate', 'This post was already saved.');
        for (const copy of input.copies) {
          const row = accessRow(input.id, 1, input.fileId, copy, saved);
          await records.insert(tx, 'post_access', row);
        }
        const detail = { postId: input.id, recipients: input.copies.length - 1 };
        await s.audit({ action: 'post.created', userId: user.id, detail }, tx);
      }),
    );
    res.status(201).json({ shareId });
  });

  /**
   * Replaces all text copies. With an unchanged `fileId`, a copy without a file keeps the one it has.
   * Anyone left out of `copies` loses access.
   */
  router.put('/posts/:id', body, async (req, res) => {
    const { user } = sessionOf(res);
    const id = parse(uuid, req.params.id);
    const input = parse(editSchema, req.body);
    checkRecipients(user.id, input.copies);
    const unused = await withFiles(input.copies, (saved) =>
      db.transaction(async (tx) => {
        const post = await ownedPost(tx, id, user.id);
        if (post.revision !== input.revision) {
          throw new AppError(409, 'edited', 'This post was changed elsewhere. Reload it first.');
        }
        checkSettings(input, post.expires_at);
        await checkKeys(tx, input.copies);
        const before = await records.find(tx, 'post_access', 'WHERE post_id = $1 FOR UPDATE', [id]);
        const old = new Map(before.map((a) => [a.recipient_id, a]));
        const revision = post.revision + 1;
        const sameFile = input.fileId !== null && input.fileId === post.file_id;

        const rows = input.copies.map((copy) => {
          if (input.fileId === null && copy.file) throw badRequest('Unexpected file.');
          const row = accessRow(id, revision, input.fileId, copy, saved);
          if (input.fileId === null || copy.file) return row;
          const kept = old.get(copy.recipientId);
          // An old file copy is only readable with the key version it was made for.
          if (!sameFile || !kept || kept.key_version !== copy.keyVersion) {
            throw badRequest('The file is missing for a recipient.');
          }
          const { file_id, file_key, file_meta, file_path, file_digest } = kept;
          return { ...row, file_id, file_key, file_meta, file_path, file_digest };
        });

        await tx.query('DELETE FROM post_access WHERE post_id = $1', [id]);
        for (const row of rows) await records.insert(tx, 'post_access', row);
        await records.update(tx, 'posts', {
          ...post,
          revision,
          file_id: input.fileId,
          expires_at: input.expiresAt,
          max_downloads: input.maxDownloads,
          download_count: sameFile ? post.download_count : 0,
          updated_at: s.now(),
        });
        await s.audit({ action: 'post.edited', userId: user.id, detail: { postId: id } }, tx);
        const kept = new Set(rows.map((r) => r.file_path));
        return before.map((a) => a.file_path).filter((p) => !kept.has(p));
      }),
    );
    await files.remove(unused);
    res.json({ ok: true });
  });

  router.delete('/posts/:id', async (req, res) => {
    const { user } = sessionOf(res);
    const id = parse(uuid, req.params.id);
    const paths = await db.transaction(async (tx) => {
      await ownedPost(tx, id, user.id);
      return deletePost(tx, id);
    });
    await files.remove(paths);
    await s.audit({ action: 'post.deleted', userId: user.id, detail: { postId: id } });
    res.json({ ok: true });
  });

  return router;
}

/** Deletes the rows and returns the files to delete once the transaction commits. */
export async function deletePost(tx: Query, id: string): Promise<string[]> {
  const rows = await tx.query<{ file_path: string | null }>(
    'SELECT file_path FROM post_access WHERE post_id = $1',
    [id],
  );
  await tx.query('DELETE FROM posts WHERE id = $1', [id]);
  return rows.flatMap((r) => (r.file_path ? [r.file_path] : []));
}
