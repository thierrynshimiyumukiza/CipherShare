/** Reads and writes rows. Every write adds an HMAC tag and every read checks it (FR-18). */

import { constantTimeEqual, encodeFields, utf8 } from '@ciphershare/crypto';
import type { Query } from './db.js';
import { TamperError } from './errors.js';
import type { KeyHolder, Keyring } from './keyring.js';
import { type Rows, type TableName, tableInfo } from './tables.js';

function encodeValue(value: unknown): Uint8Array {
  if (value === null || value === undefined) return utf8('n');
  if (value instanceof Uint8Array) {
    const out = new Uint8Array(1 + value.length);
    out[0] = 0x62; // b
    out.set(value, 1);
    return out;
  }
  if (value instanceof Date) return utf8('d' + value.toISOString());
  if (typeof value === 'number' || typeof value === 'boolean') return utf8('v' + String(value));
  if (typeof value === 'string') return utf8('s' + value);
  throw new Error('Unsupported column value');
}

function rowMessage(table: TableName, row: Record<string, unknown>): Uint8Array {
  const fields = Object.keys(tableInfo(table).columns).flatMap((c) => [
    utf8(c),
    encodeValue(row[c]),
  ]);
  return encodeFields(utf8(table), ...fields);
}

type Stored = Record<string, unknown> & { mac_version: number; mac: Uint8Array };

export class Records {
  constructor(
    private readonly keys: KeyHolder,
    private readonly onTamper: (table: TableName) => void,
  ) {}

  /** `clause` is fixed SQL after FROM, such as `WHERE id = $1 FOR UPDATE`. */
  async findWithRejects<T extends TableName>(
    q: Query,
    table: T,
    clause: string,
    params: unknown[] = [],
  ): Promise<{ rows: Rows[T][]; rejected: number }> {
    const stored = await q.query<Stored>(`SELECT * FROM ${table} ${clause}`, params);
    const rows = stored.filter((row) => {
      const tag = this.keys.current.recordTag(row.mac_version, rowMessage(table, row));
      return tag !== null && constantTimeEqual(tag, new Uint8Array(row.mac));
    });
    const rejected = stored.length - rows.length;
    if (rejected > 0) this.onTamper(table);
    return { rows: rows as unknown as Rows[T][], rejected };
  }

  /** Throws if any matching row fails its check. */
  async find<T extends TableName>(
    q: Query,
    table: T,
    clause: string,
    params: unknown[] = [],
  ): Promise<Rows[T][]> {
    const { rows, rejected } = await this.findWithRejects(q, table, clause, params);
    if (rejected > 0) throw new TamperError(table);
    return rows;
  }

  async findOne<T extends TableName>(
    q: Query,
    table: T,
    clause: string,
    params: unknown[] = [],
  ): Promise<Rows[T] | undefined> {
    return (await this.find(q, table, clause, params))[0];
  }

  /** Returns false if `ifNew` is set and the row already existed. */
  async insert<T extends TableName>(
    q: Query,
    table: T,
    row: Rows[T],
    { ifNew = false } = {},
  ): Promise<boolean> {
    const keyring = this.keys.current;
    const values = { ...row } as Record<string, unknown>;
    values.mac = keyring.recordTag(keyring.version, rowMessage(table, values));
    values.mac_version = keyring.version;
    const names = Object.keys(values);
    const inserted = await q.query(
      `INSERT INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `$${i + 1}`)})` +
        `${ifNew ? ' ON CONFLICT DO NOTHING' : ''} RETURNING mac_version`,
      Object.values(values),
    );
    return inserted.length > 0;
  }

  async update<T extends TableName>(q: Query, table: T, row: Rows[T]): Promise<void> {
    await this.updateMany(q, table, [row]);
  }

  /** Replaces whole rows, found by primary key. */
  async updateMany<T extends TableName>(
    q: Query,
    table: T,
    rows: Rows[T][],
    keyring: Keyring = this.keys.current,
  ): Promise<void> {
    const { key, columns } = tableInfo(table);
    const types: Record<string, string> = { ...columns, mac_version: 'integer', mac: 'bytea' };
    const names = Object.keys(types);
    for (let at = 0; at < rows.length; at += 100) {
      const params: unknown[] = [];
      const tuples = rows.slice(at, at + 100).map((row) => {
        const values = { ...row } as Record<string, unknown>;
        values.mac = keyring.recordTag(keyring.version, rowMessage(table, values));
        values.mac_version = keyring.version;
        return `(${names.map((n) => `$${params.push(values[n] ?? null)}::${types[n]}`).join(', ')})`;
      });
      const set = names.filter((n) => !key.includes(n)).map((n) => `${n} = v.${n}`);
      await q.query(
        `UPDATE ${table} t SET ${set.join(', ')} FROM (VALUES ${tuples.join(', ')}) ` +
          `AS v(${names.join(', ')}) WHERE ${key.map((k) => `t.${k} = v.${k}`).join(' AND ')}`,
        params,
      );
    }
  }
}
