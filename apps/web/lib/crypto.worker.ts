/**
 * All slow cryptography, away from the page, so the interface stays responsive (NFR-02). The password
 * keys and private keys live only in this worker's memory. No operation returns them.
 */

import { type Progress, fromBase64, toBase64 } from '@ciphershare/crypto';
import {
  PASSWORD_ITERATIONS,
  type PasswordKeys,
  type PlainFile,
  type Recipient,
  type UserKeys,
  derivePasswordKeys,
  encodePublicKeys,
  generateUserKeys,
  keyFingerprint,
  newPasswordSalt,
  openFile,
  openFileMeta,
  openPrivateKeys,
  openText,
  openTitle,
  sealFile,
  sealPrivateKeys,
  sealText,
} from '@ciphershare/protocol';
import type { Copy, OpenedFile, OpenedPost, Person, StoredKey } from './types';

let password: PasswordKeys | null = null;
/** Waiting for the server to accept it. */
let nextPassword: PasswordKeys | null = null;
let nextKeys: UserKeys | null = null;
let account: { id: string; username: string } | null = null;
const keys = new Map<number, UserKeys>();

function encodeAll<T extends object>(value: T): Record<keyof T, string> {
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, toBase64(v)])) as never;
}

function owner() {
  if (!account || !password) throw new Error('Your keys are locked. Reload the page.');
  return { ...account, password };
}

function keyFor(version: number): UserKeys {
  const key = keys.get(version);
  if (!key) throw new Error('The key for this post is no longer available.');
  return key;
}

const recipient = (p: Person): Recipient => ({
  userId: p.userId,
  keyVersion: p.keyVersion,
  rsaPublic: fromBase64(p.rsaPublic),
  eccPublic: fromBase64(p.eccPublic),
});

const textOf = (c: Copy) => ({
  textKey: fromBase64(c.textKey),
  title: fromBase64(c.title),
  message: fromBase64(c.message),
});

function openCopyFile(
  postId: string,
  copy: Copy,
  data: Uint8Array,
  onProgress?: Progress,
): PlainFile {
  if (!copy.fileId || !copy.fileKey || !copy.fileMeta) throw new Error('This post has no file.');
  const place = { postId, recipientId: owner().id, fileId: copy.fileId };
  const sealed = {
    fileKey: fromBase64(copy.fileKey),
    fileMeta: fromBase64(copy.fileMeta),
    fileData: data,
  };
  return openFile(keyFor(copy.keyVersion), place, sealed, onProgress);
}

const operations = {
  register({ username, password: text }: { username: string; password: string }) {
    const salt = newPasswordSalt();
    const secret = derivePasswordKeys(text, salt);
    const fresh = generateUserKeys(1);
    return {
      salt: toBase64(salt),
      iterations: PASSWORD_ITERATIONS,
      loginValue: toBase64(secret.loginValue),
      ...encodeAll(encodePublicKeys(fresh)),
      privateKeys: toBase64(sealPrivateKeys(secret, username, fresh)),
    };
  },

  /** Keeps the password keys here and returns only the login value. */
  derive(input: { password: string; salt: string; iterations: number }) {
    password = derivePasswordKeys(input.password, fromBase64(input.salt), input.iterations);
    return toBase64(password.loginValue);
  },

  /** Opens the private keys. Fails if the password was wrong or the stored keys were altered. */
  unlock(input: { id: string; username: string; keys: StoredKey[] }) {
    if (!password) throw new Error('Enter your password first.');
    keys.clear();
    for (const k of input.keys) {
      const sealed = fromBase64(k.privateKeys);
      keys.set(k.version, openPrivateKeys(password, input.username, k.version, sealed));
    }
    account = { id: input.id, username: input.username };
  },

  openTitles(posts: { id: string; copy: Copy | null }[]): (string | null)[] {
    const { id } = owner();
    return posts.map((post) => {
      if (!post.copy) return null;
      try {
        const place = { postId: post.id, recipientId: id, revision: post.copy.revision };
        return openTitle(keyFor(post.copy.keyVersion), place, textOf(post.copy));
      } catch {
        return null;
      }
    });
  },

  openPost({ postId, copy }: { postId: string; copy: Copy }): OpenedPost {
    const { id } = owner();
    const key = keyFor(copy.keyVersion);
    const text = openText(key, { postId, recipientId: id, revision: copy.revision }, textOf(copy));
    if (!copy.fileId || !copy.fileKey || !copy.fileMeta) return { ...text, file: null };
    const file = openFileMeta(
      key,
      { postId, recipientId: id, fileId: copy.fileId },
      { fileKey: fromBase64(copy.fileKey), fileMeta: fromBase64(copy.fileMeta) },
    );
    return { ...text, file };
  },

  openFile(
    { postId, copy, data }: { postId: string; copy: Copy; data: Uint8Array },
    onProgress: Progress,
  ): OpenedFile {
    return openCopyFile(postId, copy, data, onProgress) as OpenedFile;
  },

  /** One sealed copy for each person. Only people in `fileFor` get a newly sealed file. */
  sealPost(
    input: {
      postId: string;
      revision: number;
      title: string;
      message: string;
      people: Person[];
      file: PlainFile | null;
      fileId: string | null;
      fileFor: string[];
    },
    onProgress: Progress,
  ) {
    const { postId, revision, title, message, people, file, fileId, fileFor } = input;
    let finished = 0;
    return people.map((person) => {
      const to = recipient(person);
      const text = sealText(to, { postId, revision }, { title, message });
      let sealed = null;
      if (file && fileId && fileFor.includes(person.userId)) {
        const progress: Progress = (done, total) =>
          onProgress(finished * total + done, fileFor.length * total);
        sealed = encodeAll(sealFile(to, { postId, fileId }, file, progress));
        finished++;
      }
      return {
        recipientId: to.userId,
        keyVersion: to.keyVersion,
        ...encodeAll(text),
        file: sealed,
      };
    });
  },

  /** Makes new keys. Call `finishRotation` once the server has stored them. */
  startRotation() {
    const { password: secret, username } = owner();
    nextKeys = generateUserKeys(Math.max(...keys.keys()) + 1);
    return {
      version: nextKeys.version,
      ...encodeAll(encodePublicKeys(nextKeys)),
      privateKeys: toBase64(sealPrivateKeys(secret, username, nextKeys)),
    };
  },

  finishRotation() {
    if (nextKeys) keys.set(nextKeys.version, nextKeys);
    nextKeys = null;
  },

  /** Opens one of the user's copies with its old key and seals it again with the newest one. */
  moveCopy(
    { postId, copy, data }: { postId: string; copy: Copy; data: Uint8Array | null },
    onProgress: Progress,
  ) {
    const { id } = owner();
    const newest = keyFor(Math.max(...keys.keys()));
    const to = { userId: id, keyVersion: newest.version, ...encodePublicKeys(newest) };
    const place = { postId, recipientId: id, revision: copy.revision };
    const text = openText(keyFor(copy.keyVersion), place, textOf(copy));
    const file =
      data && copy.fileId
        ? encodeAll(
            sealFile(
              to,
              { postId, fileId: copy.fileId },
              openCopyFile(postId, copy, data, onProgress),
            ),
          )
        : null;
    return {
      revision: copy.revision,
      fileId: copy.fileId,
      keyVersion: to.keyVersion,
      ...encodeAll(sealText(to, { postId, revision: copy.revision }, text)),
      file,
    };
  },

  /** Seals every private key again under a new password. */
  startPasswordChange(input: { current: string; salt: string; iterations: number; next: string }) {
    const { username } = owner();
    const current = derivePasswordKeys(input.current, fromBase64(input.salt), input.iterations);
    const salt = newPasswordSalt();
    const next = derivePasswordKeys(input.next, salt);
    nextPassword = next;
    return {
      currentLoginValue: toBase64(current.loginValue),
      salt: toBase64(salt),
      iterations: PASSWORD_ITERATIONS,
      loginValue: toBase64(next.loginValue),
      keys: [...keys.values()].map((k) => ({
        version: k.version,
        privateKeys: toBase64(sealPrivateKeys(next, username, k)),
      })),
    };
  },

  finishPasswordChange() {
    if (nextPassword) password = nextPassword;
    nextPassword = null;
  },

  fingerprints(people: { rsaPublic: string; eccPublic: string }[]): string[] {
    return people.map((p) => keyFingerprint(fromBase64(p.rsaPublic), fromBase64(p.eccPublic)));
  },
};

export type Operations = typeof operations;

self.onmessage = (event: MessageEvent<{ id: number; name: keyof Operations; input: never }>) => {
  const { id, name, input } = event.data;
  let last = 0;
  const onProgress: Progress = (done, total) => {
    // At most one message per percent.
    const percent = Math.floor((100 * done) / total);
    if (percent > last) self.postMessage({ id, progress: (last = percent) });
  };
  try {
    self.postMessage({ id, result: operations[name](input, onProgress) });
  } catch (error) {
    self.postMessage({ id, error: error instanceof Error ? error.message : 'Unknown error' });
  }
};
