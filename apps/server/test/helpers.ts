import { mkdtempSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fromBase64, toBase64, totp } from '@ciphershare/crypto';
import {
  PASSWORD_ITERATIONS,
  type PasswordKeys,
  type PlainFile,
  type Recipient,
  type UserKeys,
  derivePasswordKeys,
  encodePublicKeys,
  generateUserKeys,
  newId,
  newPasswordSalt,
  openFile,
  openPrivateKeys,
  openText,
  sealFile,
  sealPrivateKeys,
  sealText,
} from '@ciphershare/protocol';
import { PGlite } from '@electric-sql/pglite';
import { createApp } from '../src/app.js';
import type { Config } from '../src/config.js';
import type { Database, Query } from '../src/db.js';
import { seedAdmin } from '../src/seed-admin.js';
import { Services } from '../src/services.js';

const ORIGIN = 'http://localhost:3000';
export const PASSWORD = 'a long test password';
export const PASSPHRASE = 'test master passphrase';

/** A real Postgres running in memory. */
export function memoryDatabase(): Database {
  const lite = new PGlite();
  const wrap = (q: Pick<PGlite, 'query'>): Query => ({
    query: async (sql, params) => (await q.query(sql, params)).rows as never[],
  });
  return {
    ...wrap(lite),
    transaction: (run) => lite.transaction((tx) => run(wrap(tx as never))),
    close: () => lite.close(),
  };
}

export async function startSystem(overrides: Partial<Config> = {}) {
  const uploadDir = mkdtempSync(join(tmpdir(), 'ciphershare-test-'));
  const config: Config = {
    databaseUrl: '',
    port: 0,
    frontendOrigin: ORIGIN,
    uploadDir,
    maxFileSize: 262_144,
    sessionIdleMs: 15 * 60_000,
    sessionMaxMs: 8 * 3_600_000,
    maxAttempts: 5,
    lockoutMs: 15 * 60_000,
    totpIssuer: 'CipherShare',
    maxRecipients: 5,
    ...overrides,
  };
  const db = memoryDatabase();
  const clock = { offset: 0 };
  const now = () => new Date(Date.now() + clock.offset);
  const services = await Services.start(config, db, PASSPHRASE, now);
  const server = createApp(services).listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api`;
  return {
    db,
    services,
    config,
    now,
    advance: (ms: number) => (clock.offset += ms),
    browser: (agent?: string) => new Browser(base, now, agent),
    admin: async () => {
      await seedAdmin(services, 'admin@example.com', PASSWORD);
      const b = new Browser(base, now);
      await b.login('admin');
      return b;
    },
    stop: async () => {
      server.closeAllConnections();
      server.close();
      await db.close();
      await rm(uploadDir, { recursive: true, force: true });
    },
  };
}
export type System = Awaited<ReturnType<typeof startSystem>>;

interface Reply {
  status: number;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  body: any;
  bytes: Uint8Array;
}

/** Does what the web client does, without a page. */
export class Browser {
  cookies = new Map<string, string>();
  csrf = '';
  username = '';
  id = '';
  totpSecret?: Uint8Array;
  recoveryCodes: string[] = [];
  password?: PasswordKeys;
  keys = new Map<number, UserKeys>();
  lastSetCookie: string[] = [];

  constructor(
    private readonly base: string,
    private readonly now: () => Date,
    public agent = 'TestBrowser/1.0',
  ) {}

  async call(
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
  ): Promise<Reply> {
    const res = await fetch(this.base + path, {
      method,
      headers: {
        'content-type': 'application/json',
        origin: ORIGIN,
        'user-agent': this.agent,
        'x-csrf-token': this.csrf,
        cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    this.lastSetCookie = res.headers.getSetCookie();
    for (const line of this.lastSetCookie) {
      const [pair] = line.split(';');
      const at = pair.indexOf('=');
      if (pair.slice(at + 1)) this.cookies.set(pair.slice(0, at), pair.slice(at + 1));
      else this.cookies.delete(pair.slice(0, at));
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    const isJson = res.headers.get('content-type')?.includes('json');
    return {
      status: res.status,
      bytes,
      body: isJson ? JSON.parse(new TextDecoder().decode(bytes)) : null,
    };
  }

  async ok(method: string, path: string, body?: unknown) {
    const reply = await this.call(method, path, body);
    if (reply.status >= 300) {
      throw new Error(`${method} ${path}: ${reply.status} ${JSON.stringify(reply.body)}`);
    }
    return reply.body;
  }

  code(stepsAhead = 0): string {
    return totp(this.totpSecret!, this.now().getTime() / 1000 + 30 * stepsAhead);
  }

  async register(username: string, details = {}): Promise<void> {
    const salt = newPasswordSalt();
    const password = derivePasswordKeys(PASSWORD, salt);
    const keys = generateUserKeys(1);
    const pub = encodePublicKeys(keys);
    await this.ok('POST', '/auth/register', {
      username,
      email: `${username}@example.com`,
      contact: '+880 1700 000000',
      bio: '',
      salt: toBase64(salt),
      iterations: PASSWORD_ITERATIONS,
      loginValue: toBase64(password.loginValue),
      rsaPublic: toBase64(pub.rsaPublic),
      eccPublic: toBase64(pub.eccPublic),
      privateKeys: toBase64(sealPrivateKeys(password, username, keys)),
      ...details,
    });
  }

  /** Password step only. Returns the server's reply. */
  async passwordStep(username: string, password = PASSWORD): Promise<Reply> {
    this.username = username;
    const { salt, iterations } = await this.ok('POST', '/auth/params', { username });
    this.password = derivePasswordKeys(password, fromBase64(salt), iterations);
    const loginValue = toBase64(this.password.loginValue);
    const reply = await this.call('POST', '/auth/login', { username, loginValue });
    if (reply.body?.setup) this.totpSecret = base32Decode(reply.body.setup.secret);
    return reply;
  }

  async login(username: string, password = PASSWORD, code?: string): Promise<void> {
    const reply = await this.passwordStep(username, password);
    if (reply.status !== 200) throw new Error(JSON.stringify(reply.body));
    const { recoveryCodes } = await this.ok('POST', '/auth/verify', { code: code ?? this.code() });
    if (recoveryCodes) this.recoveryCodes = recoveryCodes;
    await this.loadMe();
  }

  async loadMe() {
    const me = await this.ok('GET', '/account/me');
    this.csrf = me.csrf;
    this.id = me.id;
    this.keys.clear();
    for (const k of me.keys) {
      const sealed = fromBase64(k.privateKeys);
      this.keys.set(k.version, openPrivateKeys(this.password!, me.username, k.version, sealed));
    }
    return me;
  }

  get activeKeys(): UserKeys {
    return this.keys.get(Math.max(...this.keys.keys()))!;
  }

  async lookup(username: string): Promise<Recipient> {
    const r = await this.ok('POST', '/recipients', { username });
    return { ...r, rsaPublic: fromBase64(r.rsaPublic), eccPublic: fromBase64(r.eccPublic) };
  }

  /** Builds the sealed copies for a post. A file is sealed only for people in `fileFor`. */
  async copies(
    postId: string,
    revision: number,
    text: { title: string; message: string },
    usernames: string[],
    fileId: string | null,
    file?: PlainFile,
    fileFor = [this.username, ...usernames],
  ) {
    const out = [];
    for (const username of [this.username, ...usernames]) {
      const to = await this.lookup(username);
      const t = sealText(to, { postId, revision }, text);
      const f =
        file && fileFor.includes(username) ? sealFile(to, { postId, fileId: fileId! }, file) : null;
      out.push({
        recipientId: to.userId,
        keyVersion: to.keyVersion,
        ...encodeAll(t),
        file: f && encodeAll(f),
      });
    }
    return out;
  }

  async createPost(
    text: { title: string; message: string },
    usernames: string[],
    file?: PlainFile,
    settings: { expiresAt?: string; maxDownloads?: number } = {},
  ): Promise<{ id: string; shareId: string; fileId: string | null }> {
    const id = newId();
    const fileId = file ? newId() : null;
    const { shareId } = await this.ok('POST', '/posts', {
      id,
      fileId,
      expiresAt: settings.expiresAt ?? null,
      maxDownloads: settings.maxDownloads ?? null,
      copies: await this.copies(id, 1, text, usernames, fileId, file),
    });
    return { id, shareId, fileId };
  }

  async readPost(shareId: string) {
    const post = await this.ok('GET', `/posts/${shareId}`);
    const keys = this.keys.get(post.copy.keyVersion)!;
    const place = { postId: post.id, recipientId: this.id, revision: post.revision };
    const text = openText(keys, place, decodeAll(post.copy, ['textKey', 'title', 'message']));
    return { post, ...text };
  }

  async readFile(shareId: string): Promise<PlainFile> {
    const post = await this.ok('GET', `/posts/${shareId}`);
    const reply = await this.call('POST', `/posts/${shareId}/download`);
    if (reply.status !== 200) throw new Error(JSON.stringify(reply.body));
    const place = { postId: post.id, recipientId: this.id, fileId: post.fileId };
    return openFile(this.keys.get(post.copy.keyVersion)!, place, {
      ...decodeAll(post.copy, ['fileKey', 'fileMeta']),
      fileData: reply.bytes,
    });
  }
}

export function encodeAll<T extends object>(value: T): Record<keyof T, string> {
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, toBase64(v)])) as never;
}

export function decodeAll<K extends string>(
  value: Record<K, string>,
  names: K[],
): Record<K, Uint8Array> {
  return Object.fromEntries(names.map((n) => [n, fromBase64(value[n])])) as never;
}

function base32Decode(text: string): Uint8Array {
  const bits = [...text]
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0'))
    .join('');
  return Uint8Array.from(bits.match(/.{8}/g)!, (b) => parseInt(b, 2));
}
