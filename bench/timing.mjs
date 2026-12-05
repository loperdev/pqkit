#!/usr/bin/env node
// Timing check, in the style of dudect: does how long an operation takes depend on a
// secret, or on which way an input is wrong? Two classes of input are timed in random
// order and compared with Welch's t-test. |t| above about 4.5 means the two classes take
// measurably different time on this machine. Below that proves nothing: it only means
// this many samples could not tell them apart.
//
// Run with: node bench/timing.mjs [samples]     (after npm run build, on a quiet machine)
import { performance } from 'node:perf_hooks';
import { generateEncryptionKeys, generateSigningKeys, open, seal, sign, verify } from '../dist/index.js';

const SAMPLES = Number(process.argv[2] ?? 4000);

function compare(name, first, second) {
  const times = [[], []];
  for (let i = 0; i < 200; i++) (i % 2 ? second : first)();
  for (let i = 0; i < SAMPLES * 2; i++) {
    const which = crypto.getRandomValues(new Uint8Array(1))[0] & 1;
    const action = which ? second : first;
    const before = performance.now();
    action();
    times[which].push(performance.now() - before);
  }
  // Drop the slowest tenth of each class: garbage collection and scheduling noise.
  const stats = times.map((list) => {
    const kept = list.sort((a, b) => a - b).slice(0, Math.floor(list.length * 0.9));
    const mean = kept.reduce((sum, value) => sum + value, 0) / kept.length;
    const variance = kept.reduce((sum, value) => sum + (value - mean) ** 2, 0) / (kept.length - 1);
    return { mean, variance, count: kept.length };
  });
  const t = (stats[0].mean - stats[1].mean) / Math.sqrt(stats[0].variance / stats[0].count + stats[1].variance / stats[1].count);
  const verdict = Math.abs(t) > 4.5 ? 'DIFFERENT' : 'not distinguishable';
  console.log(`${name.padEnd(58)} ${(stats[0].mean * 1000).toFixed(1).padStart(9)} µs ${(stats[1].mean * 1000).toFixed(1).padStart(9)} µs   t = ${t.toFixed(1).padStart(7)}   ${verdict}`);
  return Math.abs(t);
}

const quiet = (action) => () => {
  try {
    action();
  } catch {}
};
const flipped = (bytes, index) => {
  const copy = Uint8Array.from(bytes);
  copy[index < 0 ? copy.length + index : index] ^= 1;
  return copy;
};

console.log(`\n${SAMPLES} samples per class. Columns: mean time of each class, then the t statistic.\n`);
for (const strength of ['standard', 'high']) {
  const enc = generateEncryptionKeys({ strength });
  const other = generateEncryptionKeys({ strength });
  const sig = generateSigningKeys({ strength });
  const message = crypto.getRandomValues(new Uint8Array(256));
  const sealed = seal(message, enc.publicKey);
  const sealedAgain = seal(message, enc.publicKey);
  const signature = sign(message, sig.secretKey);
  const kemEnd = sealed.length - message.length - 16 - 32;

  console.log(`${strength}`);
  compare('  control: open the same valid blob twice', quiet(() => open(sealed, enc.secretKey)), quiet(() => open(sealed, enc.secretKey)));
  compare('  open: two different valid blobs', quiet(() => open(sealed, enc.secretKey)), quiet(() => open(sealedAgain, enc.secretKey)));
  compare('  open fails: bad tag vs bad ML-KEM ciphertext', quiet(() => open(flipped(sealed, -1), enc.secretKey)), quiet(() => open(flipped(sealed, 10), enc.secretKey)));
  compare('  open fails: bad tag vs bad classical ciphertext', quiet(() => open(flipped(sealed, -1), enc.secretKey)), quiet(() => open(flipped(sealed, kemEnd - 2), enc.secretKey)));
  compare('  open fails: bad tag vs bad key commitment', quiet(() => open(flipped(sealed, -1), enc.secretKey)), quiet(() => open(flipped(sealed, kemEnd + 5), enc.secretKey)));
  compare('  open fails: bad tag vs wrong secret key', quiet(() => open(flipped(sealed, -1), enc.secretKey)), quiet(() => open(sealed, other.secretKey)));
  compare('  verify fails: bad classical half vs bad ML-DSA half', () => verify(flipped(signature, 40), message, sig.publicKey), () => verify(flipped(signature, -40), message, sig.publicKey));
  console.log('');
}
console.log('How to read this:');
console.log('- "verify" works only on public data, so a difference there reveals nothing secret.');
console.log('- At high strength a changed classical ciphertext is usually not a point on P-384 and is');
console.log('  refused before any secret is used. Anyone can check that without the key, so the large');
console.log('  difference on that line is expected and reveals nothing secret.');
console.log('- A small difference between two secret keys, or between two valid blobs, is the');
console.log('  variable-time big-number arithmetic the README warns about.');
console.log('- Signing time varies by design: ML-DSA retries a random number of times.\n');
