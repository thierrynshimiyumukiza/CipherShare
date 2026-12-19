/**
 * Rotation of a user's own keys (SRS 4.5, R-08). The browser makes new keys, then moves its copies one
 * at a time. It can stop and resume: the old key stays until nothing needs it.
 */

import { sha256 } from '@ciphershare/crypto';
import { Router, json } from 'express';
import { z } from 'zod';
import { publicKeysSchema } from './accounts.js';
import type { Query } from './db.js';
import { AppError, TamperError, notFound } from './errors.js';
import type { FileStore } from './files.js';
import { parse, sessionOf, uuid } from './http.js';
import { copyJson, copySchemas, isExpired, uploadLimit } from './posts.js';
import type { Services } from './services.js';
import type { Rows } from './tables.js';

export function userKeys(s: Services, files: FileStore) {
  const { db, records, config } = s;
  const { text, file } = copySchemas(config);
  const router = Router();

  /**
   * Rotation must not be a way around an expiry date or a download limit. Copies of those posts stay
   * under the old key, which is kept for as long as they exist.
   */
  const movable = (post: Rows['posts'], userId: string) =>
    post.owner_id === userId || (!isExpired(post, s.now()) && post.max_downloads === null);

  async function activeVersion(q: Query, userId: string): Promise<number> {
    const key = await records.findOne(q, 'user_keys', 'WHERE user_id = $1 AND active', [userId]);
    if (!key) throw new Error('User has no active key');
    return key.version;
  }

  async function outdatedCopy(q: Query, postId: string, userId: string, lock = '') {
    const post = await records.findOne(q, 'posts', `WHERE id = $1${lock}`, [postId]);
    const where = 'WHERE post_id = $1 AND recipient_id = $2';
    const access = await records.findOne(q, 'post_access', where, [postId, userId]);
    const version = await activeVersion(q, userId);
    if (!post || !access || access.key_version === version || !movable(post, userId)) {
      throw notFound();
    }
    return { access, version };
  }

  router.post('/rotate', json(), async (req, res) => {
    const { user } = sessionOf(res);
    const input = parse(z.object({ version: z.number().int(), ...publicKeysSchema }), req.body);
    await db.transaction(async (tx) => {
      const where = 'WHERE user_id = $1 ORDER BY version FOR UPDATE';
      const keys = await records.find(tx, 'user_keys', where, [user.id]);
      if (input.version !== keys[keys.length - 1].version + 1) {
        throw new AppError(409, 'keys_changed', 'Your keys have changed. Reload the page.');
      }
      const retired = keys.map((k) => ({ ...k, active: false }));
      await records.updateMany(tx, 'user_keys', retired);
      await records.insert(tx, 'user_keys', {
        user_id: user.id,
        version: input.version,
        active: true,
        rsa_public: input.rsaPublic,
        ecc_public: input.eccPublic,
        private_keys: input.privateKeys,
        created_at: s.now(),
      });
    });
    const detail = { version: input.version };
    await s.audit({ action: 'user_keys.rotated', userId: user.id, detail });
    res.json({ ok: true });
  });

  router.get('/outdated', async (_req, res) => {
    const { user } = sessionOf(res);
    const version = await activeVersion(db, user.id);
    const where = 'WHERE recipient_id = $1 AND key_version <> $2';
    const copies = await records.find(db, 'post_access', where, [user.id, version]);
    const ids = copies.map((c) => c.post_id);
    const found = await records.find(db, 'posts', 'WHERE id = ANY($1)', [ids]);
    const allowed = new Set(found.filter((p) => movable(p, user.id)).map((p) => p.id));
    res.json({
      copies: copies
        .filter((c) => allowed.has(c.post_id))
        .map((c) => ({ postId: c.post_id, ...copyJson(c) })),
      staying: copies.length - allowed.size,
    });
  });

  router.post('/outdated/:postId/file', async (req, res) => {
    const { user } = sessionOf(res);
    const { access } = await outdatedCopy(db, parse(uuid, req.params.postId), user.id);
    if (!access.file_path || !access.file_digest) throw notFound();
    const data = await files.read(access.file_path, access.file_digest);
    if (!data) {
      s.auditLater({ action: 'integrity.failed', detail: { table: 'files' } });
      throw new TamperError('files');
    }
    res.type('application/octet-stream').send(Buffer.from(data));
  });

  const movedSchema = z.object({
    revision: z.number().int(),
    fileId: uuid.nullable(),
    keyVersion: z.number().int(),
    ...text,
    file: file.nullish(),
  });

  router.put('/outdated/:postId', json({ limit: uploadLimit(config) }), async (req, res) => {
    const { user } = sessionOf(res);
    const postId = parse(uuid, req.params.postId);
    const input = parse(movedSchema, req.body);
    const path = input.file ? await files.save(input.file.fileData) : null;
    let old: string | null;
    try {
      old = await db.transaction(async (tx) => {
        const { access, version } = await outdatedCopy(tx, postId, user.id, ' FOR UPDATE');
        const same =
          access.revision === input.revision &&
          access.file_id === input.fileId &&
          version === input.keyVersion &&
          Boolean(input.file) === (access.file_id !== null);
        if (!same) throw new AppError(409, 'edited', 'This post was changed during rotation.');
        await records.update(tx, 'post_access', {
          ...access,
          key_version: version,
          text_key: input.textKey,
          title: input.title,
          message: input.message,
          file_key: input.file?.fileKey ?? null,
          file_meta: input.file?.fileMeta ?? null,
          file_path: path,
          file_digest: input.file ? sha256(input.file.fileData) : null,
        });
        return access.file_path;
      });
    } catch (error) {
      await files.remove([path]);
      throw error;
    }
    await files.remove([old]);
    res.json({ ok: true });
  });

  /** Deletes old keys that no copy needs any more. */
  router.post('/cleanup', async (_req, res) => {
    const { user } = sessionOf(res);
    const removed = await db.transaction(async (tx) => {
      await records.find(tx, 'user_keys', 'WHERE user_id = $1 FOR UPDATE', [user.id]);
      return tx.query(
        `DELETE FROM user_keys k WHERE user_id = $1 AND NOT active AND NOT EXISTS (
           SELECT 1 FROM post_access a WHERE a.recipient_id = $1 AND a.key_version = k.version
         ) RETURNING version`,
        [user.id],
      );
    });
    const detail = { removed: removed.length };
    await s.audit({ action: 'user_keys.retired', userId: user.id, detail });
    res.json(detail);
  });

  return router;
}
