import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
import { z } from 'zod';

const whole = (fallback: number) => z.coerce.number().int().positive().default(fallback);

const schema = z.object({
  DATABASE_URL: z.string().min(1),
  PORT: whole(4000),
  NODE_ENV: z.enum(['development', 'production', 'test']).default('production'),
  FRONTEND_URL: z.string().default('http://localhost:3000'),
  UPLOAD_DIR: z.string().default('./storage'),
  MAX_FILE_SIZE_BYTES: whole(262_144),
  SESSION_IDLE_MINUTES: whole(15),
  SESSION_MAX_HOURS: whole(8),
  LOGIN_MAX_ATTEMPTS: whole(5),
  LOCKOUT_MINUTES: whole(15),
  TOTP_ISSUER: z.string().default('CipherShare'),
  MAX_RECIPIENTS: whole(5),
});

export interface Config {
  databaseUrl: string;
  port: number;
  frontendOrigin: string;
  uploadDir: string;
  maxFileSize: number;
  sessionIdleMs: number;
  sessionMaxMs: number;
  maxAttempts: number;
  lockoutMs: number;
  totpIssuer: string;
  maxRecipients: number;
}

export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    // Names only. The values may be secret.
    const names = parsed.error.issues.map((i) => i.path.join('.'));
    throw new Error(`Missing or invalid settings: ${names.join(', ')}`);
  }
  const v = parsed.data;
  return {
    databaseUrl: v.DATABASE_URL,
    port: v.PORT,
    frontendOrigin: new URL(v.FRONTEND_URL).origin,
    uploadDir: v.UPLOAD_DIR,
    maxFileSize: v.MAX_FILE_SIZE_BYTES,
    sessionIdleMs: v.SESSION_IDLE_MINUTES * 60_000,
    sessionMaxMs: v.SESSION_MAX_HOURS * 3_600_000,
    maxAttempts: v.LOGIN_MAX_ATTEMPTS,
    lockoutMs: v.LOCKOUT_MINUTES * 60_000,
    totpIssuer: v.TOTP_ISSUER,
    maxRecipients: v.MAX_RECIPIENTS,
  };
}

/** From .env in development only. Otherwise it must be typed at start and is never saved (R-05). */
export async function masterPassphrase(env: NodeJS.ProcessEnv): Promise<string> {
  const fromEnv = env.MASTER_PASSPHRASE;
  if (env.NODE_ENV === 'development' && fromEnv) return fromEnv;
  if (fromEnv) throw new Error('MASTER_PASSPHRASE may be set only when NODE_ENV=development');
  if (!process.stdin.isTTY)
    throw new Error('Start the server in a terminal to type the passphrase');
  process.stdout.write('Master passphrase: ');
  const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
  const reader = createInterface({ input: process.stdin, output: silent, terminal: true });
  const answer = await new Promise<string>((resolve) => reader.question('', resolve));
  reader.close();
  process.stdout.write('\n');
  if (answer.length < 12) throw new Error('The master passphrase needs at least 12 characters');
  return answer;
}
