import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { constantTimeEqual, randomBytes, sha256, toHex } from '@ciphershare/crypto';

/** Local folder of ciphertext files. Names are random and say nothing about the content. */
export class FileStore {
  constructor(private readonly folder: string) {}

  private path(name: string): string {
    if (!/^[0-9a-f]{32}\.bin$/.test(name)) throw new Error('Invalid file name');
    return join(this.folder, name);
  }

  async save(data: Uint8Array): Promise<string> {
    await mkdir(this.folder, { recursive: true });
    const name = `${toHex(randomBytes(16))}.bin`;
    // Renaming is atomic, so a half-written file never has a valid name (NFR-04).
    await writeFile(this.path(name) + '.tmp', data, { flag: 'wx' });
    await rename(this.path(name) + '.tmp', this.path(name));
    return name;
  }

  /** Null if the file is missing or is not the one that was saved. */
  async read(name: string, digest: Uint8Array): Promise<Uint8Array | null> {
    let data: Uint8Array;
    try {
      data = new Uint8Array(await readFile(this.path(name)));
    } catch {
      return null;
    }
    return constantTimeEqual(sha256(data), new Uint8Array(digest)) ? data : null;
  }

  /** Failing to delete leaves unreferenced ciphertext, which is harmless. */
  async remove(names: (string | null)[]): Promise<void> {
    await Promise.allSettled(names.flatMap((n) => (n ? [rm(this.path(n), { force: true })] : [])));
  }
}
