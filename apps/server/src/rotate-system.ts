import type { Query } from './db.js';
import type { Keyring } from './keyring.js';
import type { Services } from './services.js';
import { TABLE_NAMES, type TableName } from './tables.js';

/** Columns sealed under the system data key. */
const SEALED: Partial<Record<TableName, string[]>> = {
  users: ['profile', 'totp_secret'],
  audit_logs: ['event'],
};

/** Lets other requests run between slow steps. */
const breathe = () => new Promise((resolve) => setImmediate(resolve));

/**
 * Creates new data and record keys, then encrypts and tags every existing row again. All or nothing:
 * if anything fails, the old keys stay in use.
 *
 * A row that fails its check is left alone. Tagging it again would make a forged row look genuine.
 */
export async function rotateSystemKeys(
  s: Services,
): Promise<{ version: number; updated: number; rejected: number }> {
  const before = s.keys.current;
  let updated = 0;
  let rejected = 0;

  async function moveTable(tx: Query, table: TableName, next: Keyring) {
    const found = await s.records.findWithRejects(tx, table, '');
    for (const row of found.rows as unknown as Record<string, unknown>[]) {
      for (const column of SEALED[table] ?? []) {
        const value = row[column] as Uint8Array | null;
        if (!value) continue;
        const id = row.id as string;
        row[column] = next.sealField(table, column, id, before.openField(table, column, id, value));
        await breathe();
      }
    }
    await s.records.updateMany(tx, table, found.rows, next);
    updated += found.rows.length;
    rejected += found.rejected;
  }

  const next = await s.db.transaction(async (tx) => {
    await tx.query(`LOCK TABLE ${TABLE_NAMES.join(', ')} IN EXCLUSIVE MODE`);
    const keyring = await before.next(tx);
    for (const table of TABLE_NAMES) await moveTable(tx, table, keyring);
    return keyring;
  });
  s.keys.current = next;
  return { version: next.version, updated, rejected };
}
