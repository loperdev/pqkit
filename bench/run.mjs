#!/usr/bin/env node
// Benchmarks for pqkit. Run with: npm run bench   (add --json for machine-readable output)
// Numbers depend on the machine and on what else it is doing; compare runs on the same one.
import { diffieHellman, generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, loadavg, tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { SEAL_OVERHEAD, SIGNATURE_LENGTH, generateEncryptionKeys, generateSigningKeys, open, seal, sign, verify } from '../dist/index.js';
import { scan } from '../dist/scan.js';

const json = process.argv.includes('--json');
const quick = process.argv.includes('--quick');
const BUDGET_MS = quick ? 150 : 1500;
const rows = [];

function measure(group, name, action, { bytes = 0 } = {}) {
  for (let i = 0; i < 3; i++) action();
  const times = [];
  const started = performance.now();
  while (times.length < 5 || (performance.now() - started < BUDGET_MS && times.length < 5000)) {
    const before = performance.now();
    action();
    times.push(performance.now() - before);
  }
  times.sort((a, b) => a - b);
  const at = (fraction) => times[Math.min(times.length - 1, Math.floor(times.length * fraction))];
  const median = at(0.5);
  rows.push({ group, name, runs: times.length, medianMs: median, p95Ms: at(0.95), maxMs: times[times.length - 1], perSecond: 1000 / median, mbPerSecond: bytes ? bytes / 1e6 / (median / 1000) : undefined });
}

const small = crypto.getRandomValues(new Uint8Array(1024));
const large = new Uint8Array(4 * 1024 * 1024);
for (let i = 0; i < large.length; i += 65536) crypto.getRandomValues(large.subarray(i, i + 65536));

for (const strength of ['standard', 'high']) {
  const group = `pqkit, ${strength}`;
  const encryption = generateEncryptionKeys({ strength });
  const signing = generateSigningKeys({ strength });
  const sealedSmall = seal(small, encryption.publicKey);
  const sealedLarge = seal(large, encryption.publicKey);
  const signatureSmall = sign(small, signing.secretKey);
  const signatureLarge = sign(large, signing.secretKey);

  measure(group, 'generate encryption keys', () => generateEncryptionKeys({ strength }));
  measure(group, 'generate signing keys', () => generateSigningKeys({ strength }));
  measure(group, 'seal 1 KB', () => seal(small, encryption.publicKey));
  measure(group, 'open 1 KB', () => open(sealedSmall, encryption.secretKey));
  measure(group, 'seal 4 MB', () => seal(large, encryption.publicKey), { bytes: large.length });
  measure(group, 'open 4 MB', () => open(sealedLarge, encryption.secretKey), { bytes: large.length });
  measure(group, 'sign 1 KB', () => sign(small, signing.secretKey));
  measure(group, 'verify 1 KB', () => verify(signatureSmall, small, signing.publicKey));
  measure(group, 'sign 4 MB', () => sign(large, signing.secretKey), { bytes: large.length });
  measure(group, 'verify 4 MB', () => verify(signatureLarge, large, signing.publicKey), { bytes: large.length });
}

// What the classical algorithms cost on their own, in Node's native OpenSSL. This is the
// starting point most projects migrate from, not a like-for-like comparison: pqkit is
// written in JavaScript and does a classical and a post-quantum operation every time.
{
  const group = 'classical only, native (for scale)';
  const ed = generateKeyPairSync('ed25519');
  const edSignature = nodeSign(null, small, ed.privateKey);
  const x = generateKeyPairSync('x25519');
  const peer = generateKeyPairSync('x25519');
  const rsa = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const rsaSignature = nodeSign('sha256', small, rsa.privateKey);
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ecSignature = nodeSign('sha256', small, ec.privateKey);
  measure(group, 'Ed25519 sign 1 KB', () => nodeSign(null, small, ed.privateKey));
  measure(group, 'Ed25519 verify 1 KB', () => nodeVerify(null, small, ed.publicKey, edSignature));
  measure(group, 'X25519 key agreement', () => diffieHellman({ privateKey: x.privateKey, publicKey: peer.publicKey }));
  measure(group, 'ECDSA P-256 sign 1 KB', () => nodeSign('sha256', small, ec.privateKey));
  measure(group, 'ECDSA P-256 verify 1 KB', () => nodeVerify('sha256', small, ec.publicKey, ecSignature));
  measure(group, 'RSA-3072 sign 1 KB', () => nodeSign('sha256', small, rsa.privateKey));
  measure(group, 'RSA-3072 verify 1 KB', () => nodeVerify('sha256', small, rsa.publicKey, rsaSignature));
}

// Scanner: a generated tree of source files with a known number of old-algorithm uses.
let scanResult;
{
  const folder = mkdtempSync(join(tmpdir(), 'pqkit-bench-'));
  try {
    const filler = Array.from({ length: 400 }, (_, i) => `export function step${i}(input) { return input.map((value) => value * ${i} + 1).filter(Boolean); }`).join('\n');
    let bytes = 0;
    let files = 0;
    for (let d = 0; d < 20; d++) {
      mkdirSync(join(folder, `module${d}`));
      for (let f = 0; f < 25; f++) {
        const text = `${filler}\nconst key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n${filler}\n`;
        writeFileSync(join(folder, `module${d}`, `file${f}.js`), text);
        bytes += text.length;
        files++;
      }
    }
    let found = 0;
    measure('scanner', `scan ${files} files, ${(bytes / 1e6).toFixed(1)} MB`, () => (found = scan(folder).findings.length), { bytes });
    scanResult = { files, bytes, findings: found };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

const sizes = ['standard', 'high'].map((strength) => {
  const encryption = generateEncryptionKeys({ strength });
  const signing = generateSigningKeys({ strength });
  return {
    strength,
    encryptionPublicKeyChars: encryption.publicKey.length,
    encryptionSecretKeyChars: encryption.secretKey.length,
    signingPublicKeyChars: signing.publicKey.length,
    signingSecretKeyChars: signing.secretKey.length,
    sealOverheadBytes: SEAL_OVERHEAD[strength],
    signatureBytes: SIGNATURE_LENGTH[strength],
  };
});

const machine = { node: process.version, cpu: cpus()[0]?.model, cores: cpus().length, platform: `${process.platform} ${process.arch}`, loadAverage: loadavg()[0] };

if (json) {
  console.log(JSON.stringify({ machine, sizes, scanner: scanResult, timings: rows }, null, 2));
} else {
  const ms = (value) => (value < 10 ? value.toFixed(2) : value.toFixed(1)).padStart(8);
  console.log(`\npqkit benchmark  ${machine.node}, ${machine.cpu}, ${machine.cores} cores, ${machine.platform}`);
  if (machine.loadAverage > machine.cores / 2) console.log(`Warning: the machine is busy (load ${machine.loadAverage.toFixed(1)}); these numbers will be worse than normal.`);
  let group = '';
  for (const row of rows) {
    if (row.group !== group) {
      group = row.group;
      console.log(`\n${group}\n${'operation'.padEnd(30)}${'median ms'.padStart(10)}${'p95 ms'.padStart(10)}${'max ms'.padStart(10)}${'per second'.padStart(12)}${'MB/s'.padStart(8)}`);
    }
    const rate = row.perSecond >= 100 ? Math.round(row.perSecond).toLocaleString('en') : row.perSecond.toFixed(1);
    console.log(`${row.name.padEnd(30)}  ${ms(row.medianMs)}  ${ms(row.p95Ms)}  ${ms(row.maxMs)}${rate.padStart(12)}${(row.mbPerSecond ? row.mbPerSecond.toFixed(0) : '').padStart(8)}`);
  }
  console.log('\nsizes');
  for (const size of sizes) {
    console.log(`  ${size.strength.padEnd(9)} seal overhead ${size.sealOverheadBytes} bytes, signature ${size.signatureBytes} bytes, public keys ${size.encryptionPublicKeyChars} and ${size.signingPublicKeyChars} characters`);
  }
  console.log(`\nscanner found ${scanResult.findings} of ${scanResult.files} planted uses\n`);
}
