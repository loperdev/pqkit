import { readFileSync } from 'node:fs';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { p384 } from '@noble/curves/nist.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';

// Project Wycheproof: test vectors built from known attacks and edge cases, maintained by
// the C2SP community. These run against the exact primitives pqkit is built from.
// See test/wycheproof/README.md for the source revision.

interface Case { tcId: number; result: 'valid' | 'invalid' | 'acceptable'; flags?: string[]; [field: string]: unknown }
interface Group { tests: Case[]; [field: string]: unknown }

const load = (name: string): Group[] => JSON.parse(readFileSync(new URL(`./wycheproof/${name}_test.json`, import.meta.url), 'utf8')).testGroups;
const hex = (value: unknown) => new Uint8Array(Buffer.from(value as string, 'hex'));
const attempt = <T>(action: () => T): T | 'threw' => {
  try {
    return action();
  } catch {
    return 'threw';
  }
};

// Runs every case and returns how many there were, failing with the case numbers that disagree.
function check(name: string, run: (test: Case, group: Group) => boolean): number {
  const wrong: number[] = [];
  let count = 0;
  for (const group of load(name)) {
    for (const test of group.tests) {
      count++;
      if (!run(test, group)) wrong.push(test.tcId);
    }
  }
  expect(wrong, `${name}: cases that disagree`).toEqual([]);
  return count;
}

const same = (a: unknown, b: Uint8Array) => a instanceof Uint8Array && Buffer.from(a).equals(Buffer.from(b));

describe('Wycheproof', { timeout: 300_000 }, () => {
  it('ChaCha20-Poly1305', () => {
    const count = check('chacha20_poly1305', (test, group) => {
      if (group.ivSize !== 96) return attempt(() => chacha20poly1305(hex(test.key), hex(test.iv), hex(test.aad))) === 'threw';
      const opened = attempt(() => chacha20poly1305(hex(test.key), hex(test.iv), hex(test.aad)).decrypt(hex(`${test.ct}${test.tag}`)));
      return test.result === 'valid' ? same(opened, hex(test.msg)) : opened === 'threw';
    });
    expect(count).toBeGreaterThan(300);
  });

  it('HKDF with SHA-256 and SHA-512', () => {
    for (const [name, hash] of [['hkdf_sha256', sha256], ['hkdf_sha512', sha512]] as const) {
      const count = check(name, (test) => {
        const output = attempt(() => hkdf(hash, hex(test.ikm), hex(test.salt), hex(test.info), test.size as number));
        return test.result === 'valid' ? same(output, hex(test.okm)) : output === 'threw';
      });
      expect(count).toBeGreaterThan(80);
    }
  });

  // pqkit refuses an all-zero result, which Wycheproof marks as acceptable to refuse.
  it('X25519', () => {
    const count = check('x25519', (test) => {
      const shared = attempt(() => x25519.getSharedSecret(hex(test.private), hex(test.public)));
      const expected = hex(test.shared);
      if (expected.every((byte) => byte === 0)) return shared === 'threw';
      return same(shared, expected);
    });
    expect(count).toBeGreaterThan(500);
  });

  it('P-384 key exchange', () => {
    const count = check('ecdh_secp384r1_ecpoint', (test) => {
      const secret = Buffer.from((test.private as string).padStart(96, '0').slice(-96), 'hex');
      const shared = attempt(() => p384.getSharedSecret(secret, hex(test.public)).subarray(1));
      if (test.result === 'invalid') return shared === 'threw';
      if (test.result === 'acceptable') return shared === 'threw' || same(shared, hex(test.shared));
      return same(shared, hex(test.shared));
    });
    expect(count).toBeGreaterThan(700);
  });

  it('Ed25519 and Ed448 under strict verification', () => {
    for (const [name, curve] of [['ed25519', ed25519], ['ed448', ed448]] as const) {
      const count = check(name, (test, group) => {
        const publicKey = hex((group.publicKey as { pk: string }).pk);
        const valid = attempt(() => curve.verify(hex(test.sig), hex(test.msg), publicKey, { zip215: false }));
        // Keys outside the prime-order group are "acceptable" to Wycheproof. pqkit refuses
        // them with a check of its own, which must catch every one of these.
        if (test.flags?.includes('MixedOrderPublicKey') || test.flags?.includes('SmallOrderPublicKey')) {
          return attempt(() => curve.Point.fromBytes(publicKey, false).isTorsionFree() && !curve.Point.fromBytes(publicKey, false).isSmallOrder()) !== true;
        }
        if (test.result === 'acceptable') return true;
        return test.result === 'valid' ? valid === true : valid !== true;
      });
      expect(count).toBeGreaterThan(80);
    }
  });

  it('ML-KEM key generation, encapsulation and decapsulation', () => {
    for (const [size, kem] of [[768, ml_kem768], [1024, ml_kem1024]] as const) {
      const keygen = check(`mlkem_${size}_keygen_seed`, (test) => {
        const keys = attempt(() => kem.keygen(hex(test.seed)));
        return keys !== 'threw' && same(keys.publicKey, hex(test.ek)) && same(keys.secretKey, hex(test.dk));
      });
      const encaps = check(`mlkem_${size}_encaps`, (test) => {
        const made = attempt(() => kem.encapsulate(hex(test.ek), hex(test.m)));
        if (test.result !== 'valid') return made === 'threw';
        return made !== 'threw' && same(made.cipherText, hex(test.c)) && same(made.sharedSecret, hex(test.K));
      });
      const decaps = check(`mlkem_${size}`, (test) => {
        const shared = attempt(() => {
          const keys = kem.keygen(hex(test.seed));
          if (!same(keys.publicKey, hex(test.ek))) throw new Error('key mismatch');
          return kem.decapsulate(hex(test.c), keys.secretKey);
        });
        return test.result === 'valid' ? same(shared, hex(test.K)) : shared === 'threw';
      });
      expect(keygen + encaps + decaps).toBeGreaterThan(550);
    }
  });

  it('ML-DSA verification and deterministic signing', () => {
    for (const [size, dsa] of [[65, ml_dsa65], [87, ml_dsa87]] as const) {
      const verified = check(`mldsa_${size}_verify`, (test, group) => {
        const options = test.ctx === undefined ? {} : { context: hex(test.ctx) };
        const valid = attempt(() => dsa.verify(hex(test.sig), hex(test.msg), hex(group.publicKey), options));
        return test.result === 'valid' ? valid === true : valid !== true;
      });
      const signed = check(`mldsa_${size}_sign_seed`, (test, group) => {
        const options = test.ctx === undefined ? {} : { context: hex(test.ctx) };
        const made = attempt(() => {
          const keys = dsa.keygen(hex(group.privateSeed));
          if (!same(keys.publicKey, hex(group.publicKey))) throw new Error('key mismatch');
          const extraEntropy = test.rnd === undefined ? false : hex(test.rnd);
          if (test.msg === undefined) return dsa.internal.sign(hex(test.mu), keys.secretKey, { externalMu: true, extraEntropy });
          return dsa.sign(hex(test.msg), keys.secretKey, { ...options, extraEntropy });
        });
        return test.result === 'valid' ? same(made, hex(test.sig)) : made === 'threw';
      });
      expect(verified + signed).toBeGreaterThan(300);
    }
  });
});
