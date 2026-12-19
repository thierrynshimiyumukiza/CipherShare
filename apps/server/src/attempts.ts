import { AppError } from './errors.js';
import type { Services } from './services.js';

/**
 * Counts failed logins and codes (FR-05). Each attempt is counted before it is checked, so sending
 * many at once does not get past the limit.
 */
export class Attempts {
  constructor(private readonly s: Services) {}

  async begin(kind: string, value: string, max = this.s.config.maxAttempts): Promise<void> {
    const { db, records, config } = this.s;
    const key = this.s.keys.current.lookupTag(`attempts/${kind}`, value);
    const now = this.s.now();
    const failures = await db.transaction(async (tx) => {
      const fresh = { key, failures: 0, last_at: now, locked_until: null };
      await records.insert(tx, 'attempts', fresh, { ifNew: true });
      const row = (await records.findOne(tx, 'attempts', 'WHERE key = $1 FOR UPDATE', [key]))!;
      if (row.locked_until && row.locked_until > now) {
        const minutes = Math.ceil((row.locked_until.getTime() - now.getTime()) / 60_000);
        throw new AppError(
          429,
          'locked',
          `Too many failed attempts. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`,
        );
      }
      const stale = row.locked_until || now.getTime() - row.last_at.getTime() > config.lockoutMs;
      const count = (stale ? 0 : row.failures) + 1;
      await records.update(tx, 'attempts', {
        key,
        failures: count,
        last_at: now,
        locked_until: count >= max ? new Date(now.getTime() + config.lockoutMs) : null,
      });
      return count;
    });
    // Each failure makes the next try a little slower.
    if (failures > 1) {
      await new Promise((resolve) => setTimeout(resolve, Math.min(failures - 1, 8) * 250));
    }
  }

  async succeeded(kind: string, value: string): Promise<void> {
    const key = this.s.keys.current.lookupTag(`attempts/${kind}`, value);
    await this.s.db.query('DELETE FROM attempts WHERE key = $1', [key]);
  }
}
