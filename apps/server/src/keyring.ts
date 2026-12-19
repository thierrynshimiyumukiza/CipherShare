/**
 * Server side of the Key Management Module (SRS 4.5).
 *
 * The master ECC key comes from the administrator's passphrase and lives only in memory. It seals
 * three kinds of system key:
 *   data    ECC key that encrypts profiles, TOTP secrets and audit events
 *   record  HMAC key that tags every database row
 *   lookup  HMAC key that turns usernames and other values into searchable tags
 */

import {
  type EccKeyPair,
  decodeEccPrivateKey,
  deriveEccKey,
  eccOpen,
  eccSeal,
  encodeEccPrivateKey,
  encodeFields,
  fromUtf8,
  generateEccKey,
  hkdfExpand,
  hmacSha256,
  pbkdf2Sha256,
  randomBytes,
  utf8,
} from '@ciphershare/crypto';
import type { Query } from './db.js';

const MASTER_ITERATIONS = 600_000;

interface Master {
  ecc: EccKeyPair;
  mac: Uint8Array;
}

function deriveMaster(passphrase: string, salt: Uint8Array): Master {
  const secret = pbkdf2Sha256(utf8(passphrase.normalize('NFKC')), salt, MASTER_ITERATIONS, 32);
  return {
    ecc: deriveEccKey(secret, 'ciphershare/master'),
    mac: hkdfExpand(secret, utf8('ciphershare/master-mac'), 32),
  };
}

const keyContext = (purpose: string, version: number) =>
  encodeFields(utf8('system_keys'), utf8(purpose), utf8(String(version)));

export class Keyring {
  private constructor(
    private readonly master: Master,
    private readonly data: Map<number, EccKeyPair>,
    private readonly record: Map<number, Uint8Array>,
    private readonly lookup: Uint8Array,
    /** Version used for everything new. Older versions stay readable. */
    readonly version: number,
  ) {}

  /** Opens the system keys, or creates them the first time. Throws on a wrong passphrase. */
  static async load(tx: Query, passphrase: string): Promise<Keyring> {
    // Two servers starting together must not both create keys.
    await tx.query('LOCK TABLE system_keys IN EXCLUSIVE MODE');
    const rows = await tx.query<{ purpose: string; version: number; sealed: Uint8Array }>(
      'SELECT purpose, version, sealed FROM system_keys ORDER BY version',
    );
    const saltRow = rows.find((r) => r.purpose === 'master-salt');
    if (!saltRow) {
      if (rows.length > 0) throw new Error('System keys are incomplete');
      const salt = randomBytes(16);
      await tx.query('INSERT INTO system_keys VALUES ($1, 1, $2, $3)', [
        'master-salt',
        salt,
        new Date(),
      ]);
      const master = deriveMaster(passphrase, salt);
      const lookup = randomBytes(32);
      const empty = new Keyring(master, new Map(), new Map(), lookup, 0);
      await empty.store(tx, 'lookup', 1, lookup);
      return empty.next(tx);
    }

    const master = deriveMaster(passphrase, new Uint8Array(saltRow.sealed));
    const data = new Map<number, EccKeyPair>();
    const record = new Map<number, Uint8Array>();
    let lookup: Uint8Array | undefined;
    for (const { purpose, version, sealed } of rows) {
      if (purpose === 'master-salt') continue;
      let key: Uint8Array;
      try {
        key = eccOpen(master.ecc.privateKey, master.mac, keyContext(purpose, version), sealed);
      } catch {
        throw new Error('System keys could not be opened: wrong passphrase or altered keys');
      }
      if (purpose === 'data') data.set(version, decodeEccPrivateKey(key));
      if (purpose === 'record') record.set(version, key);
      if (purpose === 'lookup') lookup = key;
    }
    const version = Math.max(...record.keys());
    if (!lookup || !data.has(version)) throw new Error('System keys are incomplete');
    return new Keyring(master, data, record, lookup, version);
  }

  private async store(tx: Query, purpose: string, version: number, key: Uint8Array): Promise<void> {
    const { ecc, mac } = this.master;
    const sealed = eccSeal(ecc.publicKey, mac, keyContext(purpose, version), key);
    await tx.query('INSERT INTO system_keys VALUES ($1, $2, $3, $4)', [
      purpose,
      version,
      sealed,
      new Date(),
    ]);
  }

  /**
   * A new keyring with fresh data and record keys. Use it only after the transaction commits.
   * The lookup key stays: changing it would change the fake salts of unknown usernames but not real
   * salts, which would reveal who has an account.
   */
  async next(tx: Query): Promise<Keyring> {
    const version = this.version + 1;
    const ecc = generateEccKey();
    const mac = randomBytes(32);
    await this.store(tx, 'data', version, encodeEccPrivateKey(ecc));
    await this.store(tx, 'record', version, mac);
    return new Keyring(
      this.master,
      new Map(this.data).set(version, ecc),
      new Map(this.record).set(version, mac),
      this.lookup,
      version,
    );
  }

  recordTag(version: number, message: Uint8Array): Uint8Array | null {
    const key = this.record.get(version);
    return key ? hmacSha256(key, message) : null;
  }

  /** A searchable tag. `kind` keeps tags for different uses apart. */
  lookupTag(kind: string, value: string): Uint8Array {
    return hmacSha256(this.lookup, encodeFields(utf8(kind), utf8(value)));
  }

  /** Seals one field for one place. The first 4 bytes say which key version was used. */
  sealField(table: string, column: string, id: string, text: string): Uint8Array {
    const context = encodeFields(utf8(table), utf8(column), utf8(id));
    const ecc = this.data.get(this.version)!;
    const mac = this.record.get(this.version)!;
    const sealed = eccSeal(ecc.publicKey, mac, context, utf8(text));
    const out = new Uint8Array(4 + sealed.length);
    new DataView(out.buffer).setUint32(0, this.version);
    out.set(sealed, 4);
    return out;
  }

  openField(table: string, column: string, id: string, stored: Uint8Array): string {
    const context = encodeFields(utf8(table), utf8(column), utf8(id));
    const version = new DataView(stored.buffer, stored.byteOffset).getUint32(0);
    const ecc = this.data.get(version);
    const mac = this.record.get(version);
    if (!ecc || !mac) throw new Error('Unknown system key version');
    return fromUtf8(eccOpen(ecc.privateKey, mac, context, stored.subarray(4)));
  }
}

/** Holds the current keyring, so a rotation can replace it in one step. */
export class KeyHolder {
  constructor(public current: Keyring) {}
}
