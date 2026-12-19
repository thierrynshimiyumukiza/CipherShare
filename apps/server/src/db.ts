import pg from 'pg';

export interface Query {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  query<T = any>(sql: string, params?: unknown[]): Promise<T[]>;
}

export interface Database extends Query {
  transaction<T>(run: (tx: Query) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export function connectPostgres(url: string): Database {
  // pg already checks the certificate for `require`. Naming it keeps that when pg changes its default.
  const pool = new pg.Pool({
    connectionString: url.replace('sslmode=require', 'sslmode=verify-full'),
    max: 5,
    idleTimeoutMillis: 60_000,
  });
  // Without a listener, a dropped idle connection would stop the process.
  pool.on('error', () => console.error('Idle database connection lost'));

  const wrap = (q: { query: pg.Pool['query'] }): Query => ({
    query: async (sql, params) => (await q.query(sql, params as unknown[])).rows,
  });
  return {
    ...wrap(pool),
    async transaction(run) {
      const client = await pool.connect();
      let broken = false;
      try {
        await client.query('BEGIN');
        const result = await run(wrap(client as never));
        await client.query('COMMIT');
        return result;
      } catch (error) {
        await client.query('ROLLBACK').catch(() => (broken = true));
        throw error;
      } finally {
        client.release(broken);
      }
    },
    close: () => pool.end(),
  };
}
