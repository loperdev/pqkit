import { readFileSync } from 'node:fs';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';

// NIST's own validation vectors for FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA), from the
// ACVP server, cut down to the parameter sets and modes pqkit uses.
// See test/acvp/README.md for the source revision.

type Fields = Record<string, unknown>;
interface Group extends Fields { tests: Fields[] }

const load = (name: string): Group[] => JSON.parse(readFileSync(new URL(`./acvp/${name}.json`, import.meta.url), 'utf8')).testGroups;
const hex = (value: unknown) => new Uint8Array(Buffer.from(value as string, 'hex'));
const same = (a: unknown, b: unknown) => a instanceof Uint8Array && Buffer.from(a).equals(Buffer.from(b as string, 'hex'));
const kems: Record<string, typeof ml_kem768> = { 'ML-KEM-768': ml_kem768, 'ML-KEM-1024': ml_kem1024 };
const dsas: Record<string, typeof ml_dsa65> = { 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };

function each(name: string, run: (test: Fields, group: Group) => boolean): number {
  const wrong: string[] = [];
  let count = 0;
  for (const group of load(name)) {
    for (const test of group.tests) {
      count++;
      let passed = false;
      try {
        passed = run(test, group);
      } catch {}
      if (!passed) wrong.push(`group ${group.tgId} case ${test.tcId}`);
    }
  }
  expect(wrong, `${name}: cases that disagree`).toEqual([]);
  return count;
}

describe('NIST ACVP vectors', { timeout: 300_000 }, () => {
  it('ML-KEM key generation', () => {
    const count = each('ML-KEM-keyGen-FIPS203', (test, group) => {
      const keys = kems[group.parameterSet as string].keygen(hex(`${test.d}${test.z}`));
      return same(keys.publicKey, test.ek) && same(keys.secretKey, test.dk);
    });
    expect(count).toBe(50);
  });

  it('ML-KEM encapsulation, decapsulation and key checks', () => {
    const count = each('ML-KEM-encapDecap-FIPS203', (test, group) => {
      const kem = kems[group.parameterSet as string];
      if (group.function === 'encapsulation') {
        const made = kem.encapsulate(hex(test.ek), hex(test.m));
        return same(made.cipherText, test.c) && same(made.sharedSecret, test.k);
      }
      if (group.function === 'decapsulation') return same(kem.decapsulate(hex(test.c), hex(test.dk)), test.k);
      let accepted = true;
      try {
        kem.encapsulate(hex(test.ek));
      } catch {
        accepted = false;
      }
      return accepted === test.testPassed;
    });
    expect(count).toBe(90);
  });

  it('ML-DSA key generation', () => {
    const count = each('ML-DSA-keyGen-FIPS204', (test, group) => {
      const keys = dsas[group.parameterSet as string].keygen(hex(test.seed));
      return same(keys.publicKey, test.pk) && same(keys.secretKey, test.sk);
    });
    expect(count).toBe(50);
  });

  it('ML-DSA signing, deterministic and with supplied randomness', () => {
    const count = each('ML-DSA-sigGen-FIPS204', (test, group) => {
      const dsa = dsas[group.parameterSet as string];
      const extraEntropy = group.deterministic ? false : hex(test.rnd);
      const made =
        group.signatureInterface === 'external'
          ? dsa.sign(hex(test.message), hex(test.sk), { context: hex(test.context), extraEntropy })
          : dsa.internal.sign(hex(group.externalMu ? test.mu : test.message), hex(test.sk), { externalMu: group.externalMu as boolean, extraEntropy });
      return same(made, test.signature);
    });
    expect(count).toBe(180);
  });

  it('ML-DSA verification, including signatures built to be rejected', () => {
    const count = each('ML-DSA-sigVer-FIPS204', (test, group) => {
      const dsa = dsas[group.parameterSet as string];
      let valid = false;
      try {
        valid =
          group.signatureInterface === 'external'
            ? dsa.verify(hex(test.signature), hex(test.message), hex(test.pk), { context: hex(test.context) })
            : dsa.internal.verify(hex(test.signature), hex(group.externalMu ? test.mu : test.message), hex(test.pk), { externalMu: group.externalMu as boolean });
      } catch {}
      return valid === test.testPassed;
    });
    expect(count).toBe(90);
  });
});
