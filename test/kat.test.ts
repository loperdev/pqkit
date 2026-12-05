import { readFileSync } from 'node:fs';
import { ml_kem1024_p384, ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { describe, expect, it } from 'vitest';

// Published reference values for the two hybrid key exchanges pqkit depends on.
// xwing.json: test vectors of draft-connolly-cfrg-xwing-kem.
// mlkem1024-p384.json: first three vectors of draft-irtf-cfrg-concrete-hybrid-kems-03, appendix A.3
// (unchanged in -04, appendix B.3).
// These must keep passing when the @noble dependencies are upgraded.

const load = (name: string) => JSON.parse(readFileSync(new URL(`./kat/${name}`, import.meta.url), 'utf8'));
const hex = (text: string) => Uint8Array.from(Buffer.from(text, 'hex'));
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');

describe('published reference values', () => {
  it('X-Wing', () => {
    const vectors = load('xwing.json');
    expect(vectors.length).toBe(3);
    for (const vector of vectors) {
      const keys = ml_kem768_x25519.keygen(hex(vector.seed));
      expect(toHex(keys.publicKey)).toBe(vector.pk);
      const made = ml_kem768_x25519.encapsulate(hex(vector.pk), hex(vector.eseed));
      expect(toHex(made.cipherText)).toBe(vector.ct);
      expect(toHex(made.sharedSecret)).toBe(vector.ss);
      expect(toHex(ml_kem768_x25519.decapsulate(hex(vector.ct), keys.secretKey))).toBe(vector.ss);
    }
  });

  it('MLKEM1024-P384', () => {
    const vectors = load('mlkem1024-p384.json');
    expect(vectors.length).toBe(3);
    for (const vector of vectors) {
      const keys = ml_kem1024_p384.keygen(hex(vector.seed));
      expect(toHex(keys.publicKey)).toBe(vector.encapsulation_key);
      const made = ml_kem1024_p384.encapsulate(hex(vector.encapsulation_key), hex(vector.randomness));
      expect(toHex(made.cipherText)).toBe(vector.ciphertext);
      expect(toHex(made.sharedSecret)).toBe(vector.shared_secret);
      expect(toHex(ml_kem1024_p384.decapsulate(hex(vector.ciphertext), keys.secretKey))).toBe(vector.shared_secret);
    }
  });
});
