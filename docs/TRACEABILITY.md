# Traceability

Every requirement and where it is met. An empty cell means not built yet. A filled cell in a crypto
row means the building block exists, not that the whole feature does.

## Assignment

| ID   | Requirement                                                                     | Code                                                                                                                           | Tests                                                                                                                                                  |
| ---- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A-01 | Login and Registration modules for secure authentication and account management |                                                                                                                                |                                                                                                                                                        |
| A-02 | All user information encrypted before storage and decrypted on retrieval        |                                                                                                                                |                                                                                                                                                        |
| A-03 | Passwords hashed and salted before storage                                      | `packages/crypto/src/pbkdf2.ts`                                                                                                | `packages/crypto/test/pbkdf2.test.ts`                                                                                                                  |
| A-04 | Two-step authentication: primary credentials and a second factor                | `packages/crypto/src/totp.ts`                                                                                                  | `packages/crypto/test/totp.test.ts`                                                                                                                    |
| A-05 | Key Management Module: generation, distribution, storage, rotation              | `packages/crypto/src/rsa.ts`, `packages/crypto/src/p256.ts`, `packages/crypto/src/keys.ts`                                     | `packages/crypto/test/rsa.test.ts`, `packages/crypto/test/p256.test.ts`, `packages/crypto/test/blocks.test.ts`                                         |
| A-06 | Create, view, edit posts; view or update profiles; encrypted automatically      |                                                                                                                                |                                                                                                                                                        |
| A-07 | All critical data (user information, posts, keys) stored encrypted              | `packages/crypto/src/blocks.ts`, `packages/crypto/src/keys.ts`                                                                 | `packages/crypto/test/blocks.test.ts`                                                                                                                  |
| A-08 | MAC (CBC-MAC or HMAC) verifies integrity and detects modification               | `packages/crypto/src/hmac.ts`, `packages/crypto/src/blocks.ts`                                                                 | `packages/crypto/test/hmac.test.ts`, `packages/crypto/test/blocks.test.ts`                                                                             |
| A-09 | Only asymmetric encryption; no symmetric encryption                             | `packages/crypto/src/rsa.ts`, `packages/crypto/src/elgamal.ts`                                                                 | `packages/crypto/test/rsa.test.ts`, `packages/crypto/test/elgamal.test.ts`                                                                             |
| A-10 | At least two different asymmetric algorithms, used for different parts          | `packages/crypto/src/rsa.ts`, `packages/crypto/src/elgamal.ts`                                                                 | `packages/crypto/test/rsa.test.ts`, `packages/crypto/test/elgamal.test.ts`                                                                             |
| A-11 | RBAC with separate administrator and regular user privileges                    |                                                                                                                                |                                                                                                                                                        |
| A-12 | Secure session management protects tokens and prevents hijacking                |                                                                                                                                |                                                                                                                                                        |
| A-13 | Note: all encryption algorithms implemented from scratch                        | `packages/crypto/src/bigint.ts`, `packages/crypto/src/rsa.ts`, `packages/crypto/src/p256.ts`, `packages/crypto/src/elgamal.ts` | `packages/crypto/test/bigint.test.ts`, `packages/crypto/test/rsa.test.ts`, `packages/crypto/test/p256.test.ts`, `packages/crypto/test/elgamal.test.ts` |

## Functional requirements

| ID    | Requirement                | Code                                                                                       | Tests                                                                                                          |
| ----- | -------------------------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------- |
| FR-01 | Registration               |                                                                                            |                                                                                                                |
| FR-02 | Encrypted user information | `packages/crypto/src/elgamal.ts`                                                           | `packages/crypto/test/elgamal.test.ts`                                                                         |
| FR-03 | Password protection        | `packages/crypto/src/pbkdf2.ts`                                                            | `packages/crypto/test/pbkdf2.test.ts`                                                                          |
| FR-04 | Two-step authentication    | `packages/crypto/src/totp.ts`                                                              | `packages/crypto/test/totp.test.ts`                                                                            |
| FR-05 | Attempt limits             |                                                                                            |                                                                                                                |
| FR-06 | Profiles                   |                                                                                            |                                                                                                                |
| FR-07 | Create posts               |                                                                                            |                                                                                                                |
| FR-08 | View posts                 |                                                                                            |                                                                                                                |
| FR-09 | Edit posts                 |                                                                                            |                                                                                                                |
| FR-10 | Delete posts               |                                                                                            |                                                                                                                |
| FR-11 | Local file encryption      | `packages/crypto/src/rsa.ts`                                                               | `packages/crypto/test/rsa.test.ts`                                                                             |
| FR-12 | Share links                |                                                                                            |                                                                                                                |
| FR-13 | Expiry                     |                                                                                            |                                                                                                                |
| FR-14 | Download limit             |                                                                                            |                                                                                                                |
| FR-15 | Clear errors               |                                                                                            |                                                                                                                |
| FR-16 | Key management             | `packages/crypto/src/rsa.ts`, `packages/crypto/src/p256.ts`, `packages/crypto/src/keys.ts` | `packages/crypto/test/rsa.test.ts`, `packages/crypto/test/p256.test.ts`, `packages/crypto/test/blocks.test.ts` |
| FR-17 | Encrypted storage          | `packages/crypto/src/blocks.ts`, `packages/crypto/src/keys.ts`                             | `packages/crypto/test/blocks.test.ts`                                                                          |
| FR-18 | Integrity                  | `packages/crypto/src/hmac.ts`, `packages/crypto/src/blocks.ts`                             | `packages/crypto/test/hmac.test.ts`, `packages/crypto/test/blocks.test.ts`                                     |
| FR-19 | Access control             |                                                                                            |                                                                                                                |
| FR-20 | Sessions                   |                                                                                            |                                                                                                                |

## Non-functional requirements

| ID     | Requirement     | Code | Tests |
| ------ | --------------- | ---- | ----- |
| NFR-01 | Confidentiality |      |       |
| NFR-02 | Performance     |      |       |
| NFR-03 | Usability       |      |       |
| NFR-04 | Reliability     |      |       |
| NFR-05 | Maintainability |      |       |
| NFR-06 | Compatibility   |      |       |
| NFR-07 | Safe logging    |      |       |

## Crypto modules

| Module                | Serves            | Code                                                           | Tests                                  |
| --------------------- | ----------------- | -------------------------------------------------------------- | -------------------------------------- |
| SHA-256               | A-13, FR-18       | `packages/crypto/src/sha256.ts`                                | `packages/crypto/test/sha256.test.ts`  |
| HMAC-SHA-256          | A-08, FR-18       | `packages/crypto/src/hmac.ts`                                  | `packages/crypto/test/hmac.test.ts`    |
| PBKDF2                | A-03, FR-03       | `packages/crypto/src/pbkdf2.ts`                                | `packages/crypto/test/pbkdf2.test.ts`  |
| SHA-1, HMAC-SHA-1     | FR-04             | `packages/crypto/src/sha1.ts`                                  | `packages/crypto/test/sha1.test.ts`    |
| TOTP                  | A-04, FR-04       | `packages/crypto/src/totp.ts`                                  | `packages/crypto/test/totp.test.ts`    |
| BigInt utilities      | A-13              | `packages/crypto/src/bigint.ts`                                | `packages/crypto/test/bigint.test.ts`  |
| RSA-OAEP              | A-09, A-10, FR-11 | `packages/crypto/src/rsa.ts`                                   | `packages/crypto/test/rsa.test.ts`     |
| P-256                 | A-13              | `packages/crypto/src/p256.ts`                                  | `packages/crypto/test/p256.test.ts`    |
| Koblitz, EC-ElGamal   | A-09, A-10, FR-02 | `packages/crypto/src/elgamal.ts`                               | `packages/crypto/test/elgamal.test.ts` |
| Blocks, serialization | A-07, FR-17       | `packages/crypto/src/blocks.ts`, `packages/crypto/src/keys.ts` | `packages/crypto/test/blocks.test.ts`  |
