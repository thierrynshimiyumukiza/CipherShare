# CipherShare

End-to-end encrypted file sharing for the CSE447 lab. Files and messages are encrypted in the browser with
RSA and elliptic-curve cryptography, separately for each recipient. The server cannot read them. All
cryptography is written from scratch in `packages/crypto`. It has not been audited and must not protect real
sensitive data.

## Run it

You need Node.js 22.12 or newer and a PostgreSQL database, such as a free one from Neon.

1. Run `npm install`.
2. Copy `apps/server/.env.example` to `apps/server/.env` and fill in `DATABASE_URL`, `ADMIN_EMAIL`,
   `ADMIN_PASSWORD` and `MASTER_PASSPHRASE`. Git ignores this file. Never commit it.
3. Run `npm run dev` and open http://localhost:3000.

The first start creates the tables and an administrator with the username `admin`.

Keep `MASTER_PASSPHRASE` safe. If it is lost or changed, the server cannot open the existing data. Encrypted
files are in `apps/server/storage`, so everyone who shares a database also needs to share that folder.

## Folders

| Folder              | Contents                                                   |
| ------------------- | ---------------------------------------------------------- |
| `packages/crypto`   | Our own algorithms, shared by browser and server           |
| `packages/protocol` | How passwords, keys, text and files are sealed             |
| `apps/server`       | Express API                                                |
| `apps/web`          | Next.js interface                                          |
| `docs`              | Decisions, traceability, performance and review of the SRS |

## Check it

| Command             | What it does                                                       |
| ------------------- | ------------------------------------------------------------------ |
| `npm test`          | All tests, including acceptance tests T1 to T11. Needs no database |
| `npm run lint`      | Also fails if any code uses built-in cryptography                  |
| `npm run typecheck` | Checks types                                                       |
| `npm run bench`     | Measures the cryptography                                          |
