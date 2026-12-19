# Performance

## Recommendation

| Setting                          | Value                  |
| -------------------------------- | ---------------------- |
| PBKDF2 iterations in the browser | 600,000                |
| PBKDF2 iterations on the server  | 10,000                 |
| File size limit                  | 256 KB (262,144 bytes) |

## Measurements

Intel Core i5-1035G7 laptop, Node 24.19.0, one thread, nothing else started by us at the time. Reproduce with
`npm run bench`. Chrome and Edge use the same JavaScript engine as Node. **Firefox uses another one and
has not been measured.**

| Operation                         | Samples | Median ms | p95 ms   | Max ms   |
| --------------------------------- | ------- | --------- | -------- | -------- |
| PBKDF2, 10,000 iterations         | 9       | 18.71     | 26.42    | 26.42    |
| PBKDF2, 100,000 iterations        | 9       | 165.57    | 221.34   | 221.34   |
| PBKDF2, 210,000 iterations        | 9       | 335.03    | 487.05   | 487.05   |
| PBKDF2, 310,000 iterations        | 9       | 537.56    | 685.22   | 685.22   |
| PBKDF2, 600,000 iterations        | 9       | 1104.74   | 1250.62  | 1250.62  |
| PBKDF2, 1,000,000 iterations      | 9       | 1581.07   | 2089.24  | 2089.24  |
| RSA-2048 key generation           | 40      | 587.37    | 1141.23  | 1312.01  |
| RSA encrypt, 190-byte block       | 500     | 0.16      | 0.47     | 0.94     |
| RSA decrypt, 190-byte block       | 500     | 5.99      | 12.55    | 19.08    |
| P-256 key generation              | 500     | 0.59      | 1.07     | 1.85     |
| EC-ElGamal encrypt, 30-byte chunk | 500     | 3.23      | 7.09     | 8.57     |
| EC-ElGamal decrypt, 30-byte chunk | 500     | 2.91      | 6.99     | 45.49    |
| Seal 64 KB file, one copy         | 5       | 122.45    | 133.96   | 133.96   |
| Open 64 KB file                   | 5       | 2412.90   | 2494.48  | 2494.48  |
| Seal 256 KB file, one copy        | 5       | 355.42    | 375.18   | 375.18   |
| Open 256 KB file                  | 5       | 9647.87   | 11111.50 | 11111.50 |

A sealed copy is 37% larger than the file: 89,738 bytes for 64 KB and 358,838 bytes for 256 KB.

## Why these PBKDF2 counts

- **Browser: 600,000.** This is the OWASP figure for PBKDF2-HMAC-SHA-256. It takes about 1.1 seconds here,
  once per login. 1,000,000 takes 1.6 seconds for less than one extra bit of security. Going
  lower would save little time and weaken every stolen password.
- **Server: 10,000.** The server hashes a login value that already cost 600,000 iterations, so a thief with
  the database still pays for all of them on every guess. The server pass takes about 19 ms. At 600,000
  it would block the Node process for about a second per attempt, which makes denial of service easy.
- The count is stored with each user, so it can be raised later.

## Why 256 KB

- **Opening is the limit.** RSA decryption costs about 6 to 7 ms per 190-byte block. A 256 KB file has 1,380
  blocks and took 9.6 seconds (11.1 at worst).
- **Sending is fast.** One copy takes 0.36 seconds, so six copies (five recipients and the sender) take
  about 2.1 seconds. They occupy about 2.1 MB on the server.
- Time grows in proportion to size, so 1 MB would take about 39 seconds to open.
- Ten seconds is acceptable only with a progress bar and a Web Worker (NFR-02). Blocks are independent,
  so several workers can share them. We expect that to help but have not measured it.
- **Fallback:** if opening feels too slow in Phase 4, or in Firefox, use 128 KB (about 5 seconds).
