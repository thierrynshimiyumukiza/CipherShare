// Run with: npm run bench. Close other programs first, because they distort the timings.
import { cpus } from 'node:os';
import {
  elgamalDecrypt,
  elgamalEncrypt,
  generateEccKey,
  generateRsaKey,
  pbkdf2Sha256,
  randomBytes,
  rsaDecrypt,
  rsaEncrypt,
  rsaOpen,
  rsaSeal,
} from '../dist/index.js';

function measure(name, samples, run, warmup = Math.ceil(samples / 5)) {
  for (let i = 0; i < warmup; i++) run();
  const times = [];
  for (let i = 0; i < samples; i++) {
    const start = performance.now();
    run();
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  const at = (q) => times[Math.min(samples - 1, Math.floor(q * samples))].toFixed(2);
  console.log(`| ${name} | ${samples} | ${at(0.5)} | ${at(0.95)} | ${at(1)} |`);
}

console.log(`${cpus()[0].model.trim()}, Node ${process.version}\n`);
console.log('| Operation | Samples | Median ms | p95 ms | Max ms |\n|---|---|---|---|---|');

const password = randomBytes(12);
const salt = randomBytes(16);
for (const n of [10_000, 100_000, 210_000, 310_000, 600_000, 1_000_000]) {
  measure(`PBKDF2, ${n.toLocaleString('en')} iterations`, 9, () =>
    pbkdf2Sha256(password, salt, n, 32),
  );
}

measure('RSA-2048 key generation', 40, () => generateRsaKey());
const rsa = generateRsaKey();
const block = randomBytes(190);
const rsaBlock = rsaEncrypt(rsa, block);
measure('RSA encrypt, 190-byte block', 500, () => rsaEncrypt(rsa, block));
measure('RSA decrypt, 190-byte block', 500, () => rsaDecrypt(rsa, rsaBlock));

const ecc = generateEccKey();
const chunk = randomBytes(30);
const eccBlock = elgamalEncrypt(ecc.publicKey, chunk);
measure('P-256 key generation', 500, () => generateEccKey());
measure('EC-ElGamal encrypt, 30-byte chunk', 500, () => elgamalEncrypt(ecc.publicKey, chunk));
measure('EC-ElGamal decrypt, 30-byte chunk', 500, () => elgamalDecrypt(ecc.privateKey, eccBlock));

const macKey = randomBytes(32);
const context = randomBytes(16);
for (const kib of [64, 256]) {
  const file = randomBytes(kib * 1024);
  const sealed = rsaSeal(rsa, macKey, context, file);
  measure(`Seal ${kib} KB file, one copy`, 5, () => rsaSeal(rsa, macKey, context, file));
  measure(`Open ${kib} KB file`, 5, () => rsaOpen(rsa, macKey, context, sealed));
  console.error(`${kib} KB file -> ${sealed.length} bytes per copy`);
}
