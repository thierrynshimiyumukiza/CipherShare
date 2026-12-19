import { describe, expect, it } from 'vitest';
import {
  derivePasswordKeys,
  encodePublicKeys,
  generateUserKeys,
  keyFingerprint,
  newId,
  newPasswordSalt,
  openFile,
  openFileMeta,
  openPrivateKeys,
  openText,
  openTitle,
  sealFile,
  sealPrivateKeys,
  sealText,
} from '../src/index.js';

const salt = newPasswordSalt();
const password = derivePasswordKeys('correct horse battery', salt);
const alice = generateUserKeys(1);
const bob = generateUserKeys(3);
const to = (userId: string, keys: typeof alice) => ({
  userId,
  keyVersion: keys.version,
  ...encodePublicKeys(keys),
});

describe('account protocol', () => {
  it('is repeatable, and differs by password and salt', () => {
    expect(derivePasswordKeys('correct horse battery', salt)).toEqual(password);
    expect(derivePasswordKeys('correct horse batterz', salt).loginValue).not.toEqual(
      password.loginValue,
    );
    expect(password.loginValue).not.toEqual(password.macKey);
  });

  it('refuses weak settings sent by a server', () => {
    expect(() => derivePasswordKeys('x', salt, 1000)).toThrow('unsafe');
    expect(() => derivePasswordKeys('x', salt.subarray(1))).toThrow('unsafe');
  });

  it('seals private keys to one password, user and version', () => {
    const sealed = sealPrivateKeys(password, 'alice', alice);
    expect(openPrivateKeys(password, 'alice', 1, sealed)).toEqual(alice);
    expect(() => openPrivateKeys(password, 'bob', 1, sealed)).toThrow('Integrity');
    expect(() => openPrivateKeys(password, 'alice', 2, sealed)).toThrow('Integrity');
    const bad = sealed.slice();
    bad[100] ^= 1;
    expect(() => openPrivateKeys(password, 'alice', 1, bad)).toThrow('Integrity');
  });

  it('gives each key pair its own fingerprint', () => {
    const [a, b] = [to('a', alice), to('b', bob)].map((k) =>
      keyFingerprint(k.rsaPublic, k.eccPublic),
    );
    expect(a).toMatch(/^([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
    expect(a).not.toBe(b);
  });
});

describe('post protocol', () => {
  const postId = newId();
  const fileId = newId();
  const text = { title: 'Exam notes', message: 'শুভ সকাল 🔐 '.repeat(10) };
  const place = { postId, recipientId: 'bob', revision: 1 };

  it('gives text only to the intended recipient, place and revision', () => {
    const copy = sealText(to('bob', bob), { postId, revision: 1 }, text);
    expect(openText(bob, place, copy)).toEqual(text);
    expect(openTitle(bob, place, copy)).toBe(text.title);
    expect(() => openText(alice, place, copy)).toThrow();
    expect(() => openText(bob, { ...place, revision: 2 }, copy)).toThrow('Integrity');
    expect(() => openText(bob, { ...place, postId: newId() }, copy)).toThrow('Integrity');
    expect(() => openText(bob, place, { ...copy, title: copy.message })).toThrow('Integrity');
  });

  it('returns an identical file and detects changes', () => {
    const data = new Uint8Array(5000).map((_, i) => i * 7);
    const file = { name: 'রিপোর্ট.pdf', type: 'application/pdf', data };
    const copy = sealFile(to('bob', bob), { postId, fileId }, file);
    const at = { postId, recipientId: 'bob', fileId };
    expect(openFile(bob, at, copy)).toEqual(file);
    expect(openFileMeta(bob, at, copy)).toEqual({ name: file.name, type: file.type, size: 5000 });
    copy.fileData[1000] ^= 1;
    expect(() => openFile(bob, at, copy)).toThrow('Integrity');
  });

  it('makes valid version 4 UUIDs', () => {
    expect(newId()).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
  });
});
