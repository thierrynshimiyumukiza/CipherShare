import { newId } from '@ciphershare/protocol';
import type { Config } from './config.js';
import type { Database, Query } from './db.js';
import { KeyHolder, Keyring } from './keyring.js';
import { Records } from './records.js';
import { type Rows, schemaSql } from './tables.js';

/** Never put passwords, keys, tokens, codes or plaintext content in here (NFR-07). */
export interface AuditEvent {
  action: string;
  userId?: string;
  detail?: Record<string, string | number | boolean | null>;
}

export interface Profile {
  username: string;
  email: string;
  contact: string;
  bio: string;
}

/** Everything the routes need. */
export class Services {
  readonly records: Records;
  private readonly usernames = new Map<string, string>();

  private constructor(
    readonly config: Config,
    readonly db: Database,
    readonly keys: KeyHolder,
    readonly now: () => Date,
  ) {
    this.records = new Records(keys, (table) =>
      this.auditLater({ action: 'integrity.failed', detail: { table } }),
    );
  }

  static async start(
    config: Config,
    db: Database,
    passphrase: string,
    now = () => new Date(),
  ): Promise<Services> {
    for (const sql of schemaSql()) await db.query(sql);
    const keyring = await db.transaction((tx) => Keyring.load(tx, passphrase));
    return new Services(config, db, new KeyHolder(keyring), now);
  }

  async audit(event: AuditEvent, q: Query = this.db): Promise<void> {
    const id = newId();
    const sealed = this.keys.current.sealField('audit_logs', 'event', id, JSON.stringify(event));
    await this.records.insert(q, 'audit_logs', { id, at: this.now(), event: sealed });
  }

  /**
   * For failures found inside a transaction. It uses its own connection, so a rollback cannot erase the
   * evidence, and is not awaited, because it may have to wait for that transaction to end.
   */
  auditLater(event: AuditEvent): void {
    this.audit(event).catch(() => console.error('Audit event could not be saved:', event.action));
  }

  openProfile(user: Rows['users']): Profile {
    return JSON.parse(this.keys.current.openField('users', 'profile', user.id, user.profile));
  }

  sealProfile(userId: string, profile: Profile): Uint8Array {
    return this.keys.current.sealField('users', 'profile', userId, JSON.stringify(profile));
  }

  /** Usernames never change, so opened ones are kept in memory to avoid repeated ECC work. */
  async usernamesOf(ids: string[]): Promise<Map<string, string>> {
    const missing = [...new Set(ids)].filter((id) => !this.usernames.has(id));
    if (missing.length > 0) {
      const users = await this.records.find(this.db, 'users', 'WHERE id = ANY($1)', [missing]);
      if (this.usernames.size > 5000) this.usernames.clear();
      for (const user of users) this.usernames.set(user.id, this.openProfile(user).username);
    }
    return new Map(ids.map((id) => [id, this.usernames.get(id) ?? 'unknown']));
  }
}
