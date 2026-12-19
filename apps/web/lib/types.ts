/** What the server sends. Byte values are base64. */

export interface StoredKey {
  version: number;
  active: boolean;
  rsaPublic: string;
  eccPublic: string;
  privateKeys: string;
}

export interface Me {
  id: string;
  role: 'user' | 'admin';
  username: string;
  email: string;
  contact: string;
  bio: string;
  csrf: string;
  salt: string;
  iterations: number;
  maxFileSize: number;
  maxRecipients: number;
  keys: StoredKey[];
}

export interface Copy {
  recipientId: string;
  keyVersion: number;
  revision: number;
  textKey: string;
  title: string;
  message: string;
  fileId: string | null;
  fileKey: string | null;
  fileMeta: string | null;
}

export interface PostSummary {
  id: string;
  shareId: string;
  ownerId: string;
  owner: string;
  revision: number;
  fileId: string | null;
  expiresAt: string | null;
  maxDownloads: number | null;
  downloadCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface ListedPost extends PostSummary {
  expired: boolean;
  copy: Copy | null;
}

export interface Person {
  userId: string;
  username: string;
  keyVersion: number;
  rsaPublic: string;
  eccPublic: string;
  /** The key version of the copy this person already has. Absent for new recipients. */
  copyVersion?: number;
}

export interface Post extends PostSummary {
  isOwner: boolean;
  copy: Copy;
  recipients: Person[] | null;
}

export interface OpenedPost {
  title: string;
  message: string;
  file: { name: string; type: string; size: number } | null;
}

export interface OpenedFile {
  name: string;
  type: string;
  data: Uint8Array<ArrayBuffer>;
}
