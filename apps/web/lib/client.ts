import type { Operations } from './crypto.worker';

/** A message that is ready to show to the user. */
export class UserError extends Error {
  constructor(
    message: string,
    readonly code = 'error',
  ) {
    super(message);
  }
}

export const messageOf = (error: unknown): string =>
  error instanceof UserError ? error.message : 'Something went wrong. Please try again.';

// --- Crypto worker ---

interface Waiting {
  resolve: (value: never) => void;
  reject: (error: Error) => void;
  onProgress?: (percent: number) => void;
}
let worker: Worker | null = null;
let nextId = 1;
const waiting = new Map<number, Waiting>();

function failAll(message: string) {
  for (const { reject } of waiting.values()) reject(new UserError(message));
  waiting.clear();
}

function startWorker(): Worker {
  const created = new Worker(new URL('./crypto.worker.ts', import.meta.url), { type: 'module' });
  created.onmessage = ({ data }) => {
    const call = waiting.get(data.id);
    if (!call) return;
    if (data.progress !== undefined) return call.onProgress?.(data.progress);
    waiting.delete(data.id);
    if (data.error === undefined) return call.resolve(data.result as never);
    const message =
      data.error === 'Integrity check failed'
        ? 'This content failed its integrity check, so it was not opened.'
        : data.error;
    call.reject(new UserError(message, 'crypto'));
  };
  created.onerror = () => failAll('Encryption could not start. Reload the page.');
  return created;
}

export function crypt<K extends keyof Operations>(
  name: K,
  ...[input, onProgress]: Parameters<Operations[K]> extends [infer I, ...unknown[]]
    ? [input: I, onProgress?: (percent: number) => void]
    : []
): Promise<ReturnType<Operations[K]>> {
  worker ??= startWorker();
  const id = nextId++;
  return new Promise((resolve, reject) => {
    waiting.set(id, { resolve: resolve as never, reject, onProgress });
    worker!.postMessage({ id, name, input });
  });
}

/** Ends the worker, and with it every key in memory. */
export function forgetKeys() {
  worker?.terminate();
  worker = null;
  failAll('You have been logged out.');
}

// --- Server ---

let csrf = '';
export const setCsrf = (token: string) => (csrf = token);
let onSignedOut = () => {};
export const setSignedOutHandler = (handler: () => void) => (onSignedOut = handler);

async function send(method: string, path: string, body?: unknown): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new UserError('The server cannot be reached. Check your connection.', 'offline');
  }
  if (response.ok) return response;
  const { code = 'server', message = 'The server is not available. Please try again.' } =
    await response.json().catch(() => ({}));
  if (code === 'signed_out') onSignedOut();
  throw new UserError(message, code);
}

export async function api<T = { ok: true }>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  return (await send(method, path, body)).json();
}

export async function download(path: string): Promise<Uint8Array> {
  return new Uint8Array(await (await send('POST', path)).arrayBuffer());
}
