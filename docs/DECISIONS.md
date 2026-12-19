# Decisions

Choices made while building CipherShare, with the reason for each. Newest sections are at the end.

## Scaffold

- **D-01 TypeScript 6.0, not 7.** `typescript-eslint` supports only TypeScript below 6.1, and the
  crypto ban depends on ESLint.
- **D-02 The crypto ban is an ESLint error in all application source.** It covers `node:crypto`,
  `crypto.subtle`, the `crypto` global and common crypto packages. The only exception is
  `packages/crypto/src/random.ts`, which may call `crypto.getRandomValues` (SRS 4.1). Tests may use
  `node:crypto`, only to cross-check our results.
- **D-03 The crypto package is compiled to `dist/`** and both apps import that build, so browser and
  server run the same code.
- **D-04 The apps are skeletons.** The server has `/health` and the web app has one page. Features
  belong to Phase 3 and later.
- **D-05 The credentials note is gitignored.** `EnvrironmentalVariablesSetupReference.txt` holds live
  credentials. The `.env.example` files hold placeholders, and there is no admin password variable.

## Crypto package

- **D-06 Vectors.** Every module with published vectors is tested against them. EC-ElGamal has none, so
  its test uses the RFC 5903 P-256 keys, whose `kG` and `kQ` values are published. The published OAEP
  vector uses SHA-1 and a 1024-bit key, so the OAEP code accepts a hash for that test only. Our real
  setting, SHA-256 with 2048 bits, is checked against OpenSSL in both directions.
- **D-07 Not constant time.** BigInt timing depends on the values. RSA decryption blinds its input, and
  scalar multiplication runs a fixed pattern of steps, but neither removes the leak completely. This is
  a known limit of a from-scratch JavaScript implementation.
- **D-08 OAEP errors are identical** for every failure, to stop Manger's attack.
- **D-09 RSA decryption checks its own result**, because one faulty CRT result would reveal a prime.
- **D-10 Primality** uses 40 Miller-Rabin rounds with random bases after trial division.
- **D-11 TOTP** uses SHA-1, 6 digits and 30 seconds, with one step of drift each way. `verifyTotp`
  returns the matched step, which the server must store so that a code works only once.
- **D-12 Koblitz layout:** length (1 byte), data (30), counter (1). The length byte allows messages of
  any size up to 30 bytes, and a failure to encode has probability about 2^-256.
- **D-13 Points are stored compressed** and checked to be on the curve when read, which stops
  invalid-curve attacks. An EC-ElGamal block is 66 bytes.
- **D-14 Encrypt, then tag.** `rsaOpen` and `eccOpen` check the HMAC before decrypting. This is
  essential for EC-ElGamal, whose ciphertext can be altered predictably. The tag also covers a context
  (such as post, field and recipient), so sealed data cannot be moved to another record.
- **D-15 Record fields are length-prefixed** (`encodeFields`) before tagging, so that different records
  never produce the same HMAC input.
- **D-16 RSA private keys are stored as the two primes** (256 bytes). The other values are derived.

## Parameters

- **D-17 PBKDF2:** 600,000 iterations in the browser and 10,000 on the server. Reasons and measurements are
  in [PERFORMANCE.md](PERFORMANCE.md).
- **D-18 File limit:** 256 KB, as the SRS proposed, with 128 KB as the fallback.

## SRS changes

- **D-19 All fixes in [SRS_REVIEW.md](SRS_REVIEW.md) are accepted.** Where they differ from the SRS, the
  fix wins.
  - Phase 3: R-01 (basic key management first), R-02 (MAC key for stored private keys), R-04 (fake salts),
    R-05 (master passphrase), R-06 (recovery codes), R-07 (password change), R-09 (User-Agent check),
    R-11 (one site for interface and API).
  - Phase 4: R-03 (separate HMAC key per recipient), R-08 (resumable key rotation), R-10 (key
    fingerprints).
