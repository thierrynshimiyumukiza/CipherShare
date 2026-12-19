/** The database schema (SRS 5.3). Every table also gets `mac_version` and `mac`. */

interface Table {
  key: string[];
  /** Column name to SQL type. Used to build the table and to type bulk updates. */
  columns: Record<string, string>;
  /** Constraints per column, only used when the table is created. */
  rules?: Record<string, string>;
}

export const TABLES = {
  users: {
    key: ['id'],
    columns: {
      id: 'uuid',
      username_tag: 'bytea',
      email_tag: 'bytea',
      profile: 'bytea',
      auth_salt: 'bytea',
      auth_iterations: 'integer',
      password_salt: 'bytea',
      password_iterations: 'integer',
      password_hash: 'bytea',
      role: 'text',
      status: 'text',
      totp_secret: 'bytea',
      totp_enabled: 'boolean',
      totp_last_step: 'integer',
      created_at: 'timestamptz',
    },
    rules: { username_tag: 'UNIQUE NOT NULL', email_tag: 'UNIQUE NOT NULL' },
  },
  user_keys: {
    key: ['user_id', 'version'],
    columns: {
      user_id: 'uuid',
      version: 'integer',
      active: 'boolean',
      rsa_public: 'bytea',
      ecc_public: 'bytea',
      private_keys: 'bytea',
      created_at: 'timestamptz',
    },
    rules: { user_id: 'REFERENCES users(id)' },
  },
  posts: {
    key: ['id'],
    columns: {
      id: 'uuid',
      share_id: 'text',
      owner_id: 'uuid',
      revision: 'integer',
      file_id: 'uuid',
      expires_at: 'timestamptz',
      max_downloads: 'integer',
      download_count: 'integer',
      created_at: 'timestamptz',
      updated_at: 'timestamptz',
    },
    rules: { share_id: 'UNIQUE NOT NULL', owner_id: 'NOT NULL REFERENCES users(id)' },
  },
  post_access: {
    key: ['post_id', 'recipient_id'],
    columns: {
      post_id: 'uuid',
      recipient_id: 'uuid',
      key_version: 'integer',
      revision: 'integer',
      text_key: 'bytea',
      title: 'bytea',
      message: 'bytea',
      file_id: 'uuid',
      file_key: 'bytea',
      file_meta: 'bytea',
      file_path: 'text',
      file_digest: 'bytea',
    },
    rules: {
      post_id: 'REFERENCES posts(id) ON DELETE CASCADE',
      recipient_id: 'REFERENCES users(id)',
    },
  },
  login_challenges: {
    key: ['token_hash'],
    columns: {
      token_hash: 'bytea',
      user_id: 'uuid',
      expires_at: 'timestamptz',
    },
    rules: { user_id: 'NOT NULL REFERENCES users(id)' },
  },
  sessions: {
    key: ['token_hash'],
    columns: {
      token_hash: 'bytea',
      user_id: 'uuid',
      client_hash: 'bytea',
      ip_tag: 'bytea',
      created_at: 'timestamptz',
      last_seen_at: 'timestamptz',
      expires_at: 'timestamptz',
    },
    rules: { user_id: 'NOT NULL REFERENCES users(id)' },
  },
  recovery_codes: {
    key: ['user_id', 'code_hash'],
    columns: { user_id: 'uuid', code_hash: 'bytea' },
    rules: { user_id: 'REFERENCES users(id)' },
  },
  attempts: {
    key: ['key'],
    columns: {
      key: 'bytea',
      failures: 'integer',
      last_at: 'timestamptz',
      locked_until: 'timestamptz',
    },
  },
  audit_logs: {
    key: ['id'],
    columns: { id: 'uuid', at: 'timestamptz', event: 'bytea' },
  },
} satisfies Record<string, Table>;

export type TableName = keyof typeof TABLES;
export const TABLE_NAMES = Object.keys(TABLES) as TableName[];

export function tableInfo(name: TableName): Table {
  return TABLES[name];
}

/**
 * system_keys is separate: its rows are sealed and tagged under the master key, which protects the
 * key that tags every other table.
 */
export function schemaSql(): string[] {
  const statements = [
    `CREATE TABLE IF NOT EXISTS system_keys (
      purpose text NOT NULL, version integer NOT NULL, sealed bytea NOT NULL,
      created_at timestamptz NOT NULL, PRIMARY KEY (purpose, version))`,
  ];
  for (const name of TABLE_NAMES) {
    const { key, columns, rules } = tableInfo(name);
    const lines = Object.entries(columns).map(([c, type]) => `${c} ${type} ${rules?.[c] ?? ''}`);
    lines.push('mac_version integer NOT NULL', 'mac bytea NOT NULL');
    lines.push(`PRIMARY KEY (${key.join(', ')})`);
    statements.push(`CREATE TABLE IF NOT EXISTS ${name} (${lines.join(', ')})`);
  }
  for (const [table, column] of [
    ['posts', 'owner_id'],
    ['post_access', 'recipient_id'],
    ['sessions', 'user_id'],
    ['login_challenges', 'user_id'],
    ['audit_logs', 'at'],
  ]) {
    statements.push(`CREATE INDEX IF NOT EXISTS ${table}_${column} ON ${table} (${column})`);
  }
  return statements;
}

type Nullable<T> = T | null;
export interface Rows {
  users: {
    id: string;
    username_tag: Uint8Array;
    email_tag: Uint8Array;
    profile: Uint8Array;
    auth_salt: Uint8Array;
    auth_iterations: number;
    password_salt: Uint8Array;
    password_iterations: number;
    password_hash: Uint8Array;
    role: 'user' | 'admin';
    status: 'active' | 'disabled';
    totp_secret: Nullable<Uint8Array>;
    totp_enabled: boolean;
    totp_last_step: number;
    created_at: Date;
  };
  user_keys: {
    user_id: string;
    version: number;
    active: boolean;
    rsa_public: Uint8Array;
    ecc_public: Uint8Array;
    private_keys: Uint8Array;
    created_at: Date;
  };
  posts: {
    id: string;
    share_id: string;
    owner_id: string;
    revision: number;
    file_id: Nullable<string>;
    expires_at: Nullable<Date>;
    max_downloads: Nullable<number>;
    download_count: number;
    created_at: Date;
    updated_at: Date;
  };
  post_access: {
    post_id: string;
    recipient_id: string;
    key_version: number;
    revision: number;
    text_key: Uint8Array;
    title: Uint8Array;
    message: Uint8Array;
    file_id: Nullable<string>;
    file_key: Nullable<Uint8Array>;
    file_meta: Nullable<Uint8Array>;
    file_path: Nullable<string>;
    file_digest: Nullable<Uint8Array>;
  };
  login_challenges: { token_hash: Uint8Array; user_id: string; expires_at: Date };
  sessions: {
    token_hash: Uint8Array;
    user_id: string;
    client_hash: Uint8Array;
    ip_tag: Uint8Array;
    created_at: Date;
    last_seen_at: Date;
    expires_at: Date;
  };
  recovery_codes: { user_id: string; code_hash: Uint8Array };
  attempts: {
    key: Uint8Array;
    failures: number;
    last_at: Date;
    locked_until: Nullable<Date>;
  };
  audit_logs: { id: string; at: Date; event: Uint8Array };
}
