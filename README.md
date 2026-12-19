# CipherShare

End-to-end encrypted file sharing for the CSE447 lab. All cryptography is written from scratch in
`packages/crypto`. It has not been audited and must not protect real sensitive data.

| Folder            | Contents                                         |
| ----------------- | ------------------------------------------------ |
| `packages/crypto` | Our own algorithms, shared by browser and server |
| `apps/server`     | Express API                                      |
| `apps/web`        | Next.js interface                                |
| `docs`            | Decisions, traceability, performance             |

Run `npm install`, then `npm test`, `npm run lint`, `npm run typecheck` or `npm run bench`.
