/**
 * End-to-end encryption of posts. Every recipient, and the sender, gets a separate copy with its own
 * random HMAC keys, so no recipient can forge another's copy (R-03). Text and file have different
 * keys, so the owner can edit the text without encrypting the file again.
 */

import {
  type Progress,
  decodePoint,
  decodeRsaPublicKey,
  eccOpen,
  eccSeal,
  encodeFields,
  fromUtf8,
  randomBytes,
  rsaOpen,
  rsaSeal,
  toHex,
  unwrapKey,
  utf8,
  wrapKey,
} from '@ciphershare/crypto';
import type { UserKeys } from './account.js';

export const MAX_TITLE_BYTES = 120;
export const MAX_MESSAGE_BYTES = 2000;
export const MAX_FILE_NAME_BYTES = 200;

export interface Recipient {
  userId: string;
  keyVersion: number;
  rsaPublic: Uint8Array;
  eccPublic: Uint8Array;
}

export interface TextCopy {
  textKey: Uint8Array;
  title: Uint8Array;
  message: Uint8Array;
}

export interface FileCopy {
  fileKey: Uint8Array;
  fileMeta: Uint8Array;
  fileData: Uint8Array;
}

export interface PlainFile {
  name: string;
  type: string;
  data: Uint8Array;
}

/** Where a text copy belongs. Part of the tag, so a copy cannot be moved or rolled back. */
export interface TextPlace {
  postId: string;
  recipientId: string;
  revision: number;
}

export interface FilePlace {
  postId: string;
  recipientId: string;
  fileId: string;
}

/** A random version 4 UUID. */
export function newId(): string {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return toHex(b).replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
}

const textContext = (p: TextPlace, field: string) =>
  encodeFields(utf8(field), utf8(p.postId), utf8(p.recipientId), utf8(String(p.revision)));
const fileContext = (p: FilePlace, field: string) =>
  encodeFields(utf8(field), utf8(p.postId), utf8(p.recipientId), utf8(p.fileId));

export function sealText(
  to: Recipient,
  place: Omit<TextPlace, 'recipientId'>,
  text: { title: string; message: string },
): TextCopy {
  const ecc = decodePoint(to.eccPublic);
  const macKey = randomBytes(32);
  const at = { ...place, recipientId: to.userId };
  return {
    textKey: wrapKey(ecc, macKey),
    title: eccSeal(ecc, macKey, textContext(at, 'title'), utf8(text.title)),
    message: eccSeal(ecc, macKey, textContext(at, 'message'), utf8(text.message)),
  };
}

export function openTitle(
  keys: UserKeys,
  place: TextPlace,
  copy: Pick<TextCopy, 'textKey' | 'title'>,
): string {
  const d = keys.ecc.privateKey;
  const macKey = unwrapKey(d, copy.textKey);
  return fromUtf8(eccOpen(d, macKey, textContext(place, 'title'), copy.title));
}

export function openText(
  keys: UserKeys,
  place: TextPlace,
  copy: TextCopy,
): { title: string; message: string } {
  const d = keys.ecc.privateKey;
  const macKey = unwrapKey(d, copy.textKey);
  return {
    title: fromUtf8(eccOpen(d, macKey, textContext(place, 'title'), copy.title)),
    message: fromUtf8(eccOpen(d, macKey, textContext(place, 'message'), copy.message)),
  };
}

export function sealFile(
  to: Recipient,
  place: Omit<FilePlace, 'recipientId'>,
  file: PlainFile,
  onProgress?: Progress,
): FileCopy {
  const ecc = decodePoint(to.eccPublic);
  const macKey = randomBytes(32);
  const at = { ...place, recipientId: to.userId };
  const meta = utf8(JSON.stringify({ name: file.name, type: file.type, size: file.data.length }));
  return {
    fileKey: wrapKey(ecc, macKey),
    fileMeta: eccSeal(ecc, macKey, fileContext(at, 'file-meta'), meta),
    fileData: rsaSeal(
      decodeRsaPublicKey(to.rsaPublic),
      macKey,
      fileContext(at, 'file'),
      file.data,
      onProgress,
    ),
  };
}

export function openFileMeta(
  keys: UserKeys,
  place: FilePlace,
  copy: Pick<FileCopy, 'fileKey' | 'fileMeta'>,
): { name: string; type: string; size: number } {
  const d = keys.ecc.privateKey;
  const macKey = unwrapKey(d, copy.fileKey);
  return JSON.parse(fromUtf8(eccOpen(d, macKey, fileContext(place, 'file-meta'), copy.fileMeta)));
}

export function openFile(
  keys: UserKeys,
  place: FilePlace,
  copy: FileCopy,
  onProgress?: Progress,
): PlainFile {
  const { name, type } = openFileMeta(keys, place, copy);
  const macKey = unwrapKey(keys.ecc.privateKey, copy.fileKey);
  const data = rsaOpen(keys.rsa, macKey, fileContext(place, 'file'), copy.fileData, onProgress);
  return { name, type, data };
}
