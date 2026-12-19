import { Router, json } from 'express';
import { z } from 'zod';
import { AppError, notFound } from './errors.js';
import type { FileStore } from './files.js';
import { parse, sessionOf, uuid } from './http.js';
import { deletePost, isExpired } from './posts.js';
import { rotateSystemKeys } from './rotate-system.js';
import type { AuditEvent, Services } from './services.js';
import type { TableName } from './tables.js';

const PAGE = 25;
const pageSchema = z.object({ page: z.coerce.number().int().min(0).max(100_000).default(0) });

/** Administrators manage accounts, shares, logs and system keys. They can read no post (SRS 2). */
export function admin(s: Services, files: FileStore) {
  const { db, records } = s;
  const router = Router();
  router.use(json());
  let rotating = false;

  /** One page of rows. Rows that fail their check are counted instead of shown. */
  async function pageOf<T extends TableName>(table: T, order: string, query: unknown) {
    const { page } = parse(pageSchema, query);
    const clause = `ORDER BY ${order} LIMIT $1 OFFSET $2`;
    const found = await records.findWithRejects(db, table, clause, [PAGE + 1, page * PAGE]);
    const more = found.rows.length + found.rejected > PAGE;
    return { rows: found.rows.slice(0, PAGE), rejected: found.rejected, more };
  }

  router.get('/users', async (req, res) => {
    const { rows, ...rest } = await pageOf('users', 'created_at, id', req.query);
    const names = await s.usernamesOf(rows.map((u) => u.id));
    res.json({
      ...rest,
      users: rows.map((u) => ({
        id: u.id,
        username: names.get(u.id),
        role: u.role,
        status: u.status,
        twoFactor: u.totp_enabled,
        createdAt: u.created_at,
      })),
    });
  });

  router.put('/users/:id/status', async (req, res) => {
    const { user: me } = sessionOf(res);
    const id = parse(uuid, req.params.id);
    const { status } = parse(z.object({ status: z.enum(['active', 'disabled']) }), req.body);
    if (id === me.id) throw new AppError(400, 'self', 'You cannot disable your own account.');
    await db.transaction(async (tx) => {
      const user = await records.findOne(tx, 'users', 'WHERE id = $1 FOR UPDATE', [id]);
      if (!user) throw new AppError(404, 'no_user', 'There is no such user.');
      await records.update(tx, 'users', { ...user, status });
      if (status === 'disabled') {
        await tx.query('DELETE FROM sessions WHERE user_id = $1', [id]);
        await tx.query('DELETE FROM login_challenges WHERE user_id = $1', [id]);
      }
      await s.audit({ action: `account.${status}`, userId: me.id, detail: { target: id } }, tx);
    });
    res.json({ ok: true });
  });

  router.get('/shares', async (req, res) => {
    const { rows, ...rest } = await pageOf('posts', 'created_at DESC, id', req.query);
    const names = await s.usernamesOf(rows.map((p) => p.owner_id));
    res.json({
      ...rest,
      shares: rows.map((p) => ({
        id: p.id,
        owner: names.get(p.owner_id),
        hasFile: p.file_id !== null,
        expired: isExpired(p, s.now()),
        expiresAt: p.expires_at,
        maxDownloads: p.max_downloads,
        downloadCount: p.download_count,
        createdAt: p.created_at,
      })),
    });
  });

  router.delete('/shares/:id', async (req, res) => {
    const { user: me } = sessionOf(res);
    const id = parse(uuid, req.params.id);
    const paths = await db.transaction(async (tx) => {
      const [post] = await tx.query('SELECT id FROM posts WHERE id = $1 FOR UPDATE', [id]);
      if (!post) throw notFound();
      const removed = await deletePost(tx, id);
      await s.audit({ action: 'share.removed', userId: me.id, detail: { postId: id } }, tx);
      return removed;
    });
    await files.remove(paths);
    res.json({ ok: true });
  });

  router.get('/logs', async (req, res) => {
    const { rows, ...rest } = await pageOf('audit_logs', 'at DESC, id', req.query);
    const events = rows.map((row) => ({
      id: row.id,
      at: row.at,
      event: JSON.parse(
        s.keys.current.openField('audit_logs', 'event', row.id, row.event),
      ) as AuditEvent,
    }));
    const names = await s.usernamesOf(events.flatMap((e) => e.event.userId ?? []));
    res.json({
      ...rest,
      logs: events.map(({ id, at, event }) => ({
        id,
        at,
        action: event.action,
        username: event.userId ? names.get(event.userId) : null,
        detail: event.detail ?? null,
      })),
    });
  });

  router.get('/system-keys', async (_req, res) => {
    const keys = await db.query(
      `SELECT purpose, version, created_at AS "createdAt" FROM system_keys
       WHERE purpose <> 'master-salt' ORDER BY purpose, version DESC`,
    );
    res.json({ current: s.keys.current.version, keys });
  });

  router.post('/system-keys/rotate', async (_req, res) => {
    const { user: me } = sessionOf(res);
    if (rotating) throw new AppError(409, 'busy', 'A rotation is already running.');
    rotating = true;
    try {
      const result = await rotateSystemKeys(s);
      await s.audit({ action: 'system_keys.rotated', userId: me.id, detail: result });
      res.json(result);
    } finally {
      rotating = false;
    }
  });

  return router;
}
