import {
  constants,
  createPrivateKey,
  createPublicKey,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
} from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { bigIntToBytes, bitLength, bytesToBigInt, modPow } from '../src/bigint.js';
import { fromHex, toHex, utf8 } from '../src/bytes.js';
import {
  RSA_MAX_MESSAGE,
  generateRsaKey,
  oaepDecode,
  oaepEncode,
  rsaDecrypt,
  rsaEncrypt,
  rsaKeyFromPrimes,
  rsaPrivateOperation,
  rsaPublicKey,
  rsaPublicOperation,
} from '../src/rsa.js';
import { sha1 } from '../src/sha1.js';

const key = generateRsaKey();
const other = generateRsaKey();

const b64 = (v: bigint) =>
  Buffer.from(bigIntToBytes(v, Math.ceil(bitLength(v) / 8))).toString('base64url');
const jwk = {
  kty: 'RSA',
  n: b64(key.n),
  e: b64(key.e),
  d: b64(key.d),
  p: b64(key.p),
  q: b64(key.q),
  dp: b64(key.dP),
  dq: b64(key.dQ),
  qi: b64(key.qInv),
};
const oaep = { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };

describe('RSA-OAEP published vector', () => {
  // RSA Laboratories, pkcs-1v2-1 oaep-vect.txt, example 1.1 (1024-bit key, SHA-1).
  const hash = { hash: sha1, size: 20 };
  const p = BigInt(
    '0xd32737e7267ffe1341b2d5c0d150a81b586fb3132bed2f8d5262864a9cb9f30a' +
      'f38be448598d413a172efb802c21acf1c11c520c2f26a471dcad212eac7ca39d',
  );
  const q = BigInt(
    '0xcc8853d1d54da630fac004f471f281c7b8982d8224a490edbeb33d3e3d5cc93c' +
      '4765703d1dd791642f1f116a0dd852be2419b2af72bfe9a030e860b0288b5d77',
  );
  const n = BigInt(
    '0xa8b3b284af8eb50b387034a860f146c4919f318763cd6c5598c8ae4811a1e0ab' +
      'c4c7e0b082d693a5e7fced675cf4668512772c0cbc64a742c6c630f533c8cc72' +
      'f62ae833c40bf25842e984bb78bdbf97c0107d55bdb662f5c4e0fab9845cb514' +
      '8ef7392dd3aaff93ae1e6b667bb3d4247616d4f5ba10d4cfd226de88d39f16fb',
  );
  const message = '6628194e12073db03ba94cda9ef9532397d50dba79b987004afefe34';
  const seed = fromHex('18b776ea21069d69776a33e96bad48e1dda0a5ef');
  const ciphertext =
    '354fe67b4a126d5d35fe36c777791a3f7ba13def484e2d3908aff722fad468fb' +
    '21696de95d0be911c2d3174f8afcc201035f7b6d8e69402de5451618c21a535f' +
    'a9d7bfc5b8dd9fc243f8cf927db31322d6e881eaa91a996170e657a05a266426' +
    'd98c88003f8477c1227094a0d9fa1e8c4024309ce1ecccb5210035d47ac72e8a';
  const vectorKey = rsaKeyFromPrimes(p, q);

  it('encrypts to the published ciphertext', () => {
    expect(vectorKey.n).toBe(n);
    const encoded = oaepEncode(fromHex(message), 128, seed, undefined, hash);
    const c = rsaPublicOperation(vectorKey, bytesToBigInt(encoded));
    expect(toHex(bigIntToBytes(c, 128))).toBe(ciphertext);
  });

  it('decrypts the published ciphertext', () => {
    const m = rsaPrivateOperation(vectorKey, BigInt('0x' + ciphertext));
    expect(toHex(oaepDecode(bigIntToBytes(m, 128), undefined, hash))).toBe(message);
  });
});

describe('RSA-2048-OAEP-SHA-256', () => {
  it('generates a valid 2048-bit key that OpenSSL accepts', () => {
    expect(bitLength(key.n)).toBe(2048);
    expect(key.p * key.q).toBe(key.n);
    expect(key.n).not.toBe(other.n);
    expect(createPrivateKey({ key: jwk, format: 'jwk' }).asymmetricKeyDetails).toMatchObject({
      modulusLength: 2048,
      publicExponent: 65537n,
    });
  });

  it('gives the same result with the CRT as without it', () => {
    const c = bytesToBigInt(new Uint8Array(randomBytes(255)));
    expect(rsaPrivateOperation(key, c)).toBe(modPow(c, key.d, key.n));
  });

  it('decrypts what OpenSSL encrypts, and the reverse, for every kind of length', () => {
    const publicKey = createPublicKey({ key: jwk, format: 'jwk' });
    const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
    for (const length of [0, 1, 32, 189, 190]) {
      const message = new Uint8Array(randomBytes(length));
      const theirs = publicEncrypt({ key: publicKey, ...oaep }, message);
      expect(toHex(rsaDecrypt(key, new Uint8Array(theirs)))).toBe(toHex(message));
      const ours = rsaEncrypt(rsaPublicKey(key), message);
      expect(ours).toHaveLength(256);
      expect(privateDecrypt({ key: privateKey, ...oaep }, ours).toString('hex')).toBe(
        toHex(message),
      );
    }
  });

  it('keeps leading zeros and 0x01 bytes in the message', () => {
    for (const hex of ['00', '0001', '010101', '00000000ff']) {
      expect(toHex(rsaDecrypt(key, rsaEncrypt(key, fromHex(hex))))).toBe(hex);
    }
  });

  it('is randomized', () => {
    expect(rsaEncrypt(key, utf8('same'))).not.toEqual(rsaEncrypt(key, utf8('same')));
  });

  it('refuses a message that is too long', () => {
    expect(RSA_MAX_MESSAGE).toBe(190);
    expect(() => rsaEncrypt(key, new Uint8Array(191))).toThrow('too long');
  });

  it('gives one identical error for every decryption failure', () => {
    const good = rsaEncrypt(key, utf8('secret'), utf8('label'));
    const flipped = good.slice();
    flipped[200] ^= 1;
    const attempts = [
      () => rsaDecrypt(key, flipped, utf8('label')),
      () => rsaDecrypt(key, good, utf8('wrong label')),
      () => rsaDecrypt(other, rsaEncrypt(key, utf8('x'))),
      () => rsaDecrypt(key, good.subarray(1), utf8('label')),
      () => rsaDecrypt(key, new Uint8Array(256).fill(0xff)),
      () => rsaDecrypt(key, new Uint8Array(256)),
      // Valid RSA, but no 0x01 separator and a non-zero first byte.
      () => oaepDecode(new Uint8Array(256)),
      () => oaepDecode(oaepEncode(utf8('m'), 256, new Uint8Array(32)).fill(1, 0, 1)),
    ];
    for (const attempt of attempts) expect(attempt).toThrow(/^RSA decryption failed$/);
    expect(rsaDecrypt(key, good, utf8('label'))).toEqual(utf8('secret'));
  });
});
