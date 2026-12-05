import { describe, expect, it } from 'vitest';
import { generateSigningKeys, sign, verify } from '../src/index.js';

// D. J. Bernstein, "Exploiting ML-DSA bugs" (2026) shows two easy coding mistakes in ML-DSA
// signing that still produce signatures every verifier accepts, and that give away the key
// after two signatures:
//   1. the secret mask y repeats coefficients (patterns AABBCC, ABAB, A0B0);
//   2. the mask y is the same for different signatures (the PlayStation 3 mistake).
// A signature carries z = y + c*s1, where every coefficient of c*s1 is at most BETA in size.
// So a repeated mask shows up as coefficients of z that are almost equal, which is
// something only chance (about 1 in 1,000) produces in correct signatures.
//
// The byte-exact NIST vectors in acvp.test.ts are the stronger check on the library
// underneath; this one looks at the signatures pqkit itself hands out.

const GAMMA1 = 1 << 19;
const PARAMETERS = {
  standard: { curve: 64, challenge: 48, polynomials: 5, beta: 196 },
  high: { curve: 114, challenge: 64, polynomials: 7, beta: 120 },
} as const;

function maskedSecret(signature: Uint8Array, strength: keyof typeof PARAMETERS): number[] {
  const { curve, challenge, polynomials } = PARAMETERS[strength];
  const packed = signature.subarray(6 + curve + challenge, 6 + curve + challenge + polynomials * 640);
  const z: number[] = [];
  for (let i = 0; i < polynomials * 256; i++) {
    const bit = i * 20;
    const at = bit >> 3;
    const raw = ((packed[at] | (packed[at + 1] << 8) | (packed[at + 2] << 16) | (packed[at + 3] << 24)) >>> (bit & 7)) & 0xfffff;
    z.push(GAMMA1 - raw);
  }
  return z;
}

const rate = (hits: number, total: number) => hits / total;

for (const strength of ['standard', 'high'] as const) {
  describe(`ML-DSA signing mistakes (${strength})`, () => {
    const { beta, polynomials } = PARAMETERS[strength];
    const keys = generateSigningKeys({ strength });
    const messages = Array.from({ length: 12 }, (_, i) => `message ${i}`);
    const signatures = messages.map((message) => sign(message, keys.secretKey));
    const all = signatures.map((signature) => maskedSecret(signature, strength));
    const count = polynomials * 256;

    it('decodes z the way the verifier does', () => {
      for (const [i, signature] of signatures.entries()) expect(verify(signature, messages[i], keys.publicKey)).toBe(true);
      for (const z of all) {
        expect(z.length).toBe(count);
        expect(Math.max(...z.map(Math.abs))).toBeLessThan(GAMMA1 - beta);
        // Coefficients fill the range: a mask that was not random would not.
        expect(Math.max(...z)).toBeGreaterThan(GAMMA1 / 2);
        expect(Math.min(...z)).toBeLessThan(-GAMMA1 / 2);
      }
    });

    it('the mask does not repeat coefficients inside a signature', () => {
      let next = 0;
      let second = 0;
      let nearZero = 0;
      for (const z of all) {
        for (let i = 0; i + 2 < count; i++) {
          if (Math.abs(z[i] - z[i + 1]) <= 2 * beta) next++;
          if (Math.abs(z[i] - z[i + 2]) <= 2 * beta) second++;
          if (Math.abs(z[i]) <= beta) nearZero++;
        }
      }
      const total = all.length * (count - 2);
      // A buggy mask gives 0.5 or more; a correct one about 0.001.
      expect(rate(next, total)).toBeLessThan(0.01);
      expect(rate(second, total)).toBeLessThan(0.01);
      expect(rate(nearZero, total)).toBeLessThan(0.01);
    });

    it('the mask is different for every signature, of different messages and of the same one', () => {
      const again = maskedSecret(sign(messages[0], keys.secretKey), strength);
      const pairs: [number[], number[]][] = [[all[0], again]];
      for (let i = 0; i < all.length; i++) for (let j = i + 1; j < all.length; j++) pairs.push([all[i], all[j]]);
      for (const [a, b] of pairs) {
        let close = 0;
        for (let i = 0; i < count; i++) if (Math.abs(a[i] - b[i]) <= 2 * beta) close++;
        expect(rate(close, count)).toBeLessThan(0.02);
      }
    });

    it('this test would catch the mistakes: doctored signatures trip it', () => {
      const z = all[0];
      const paired = z.map((_, i) => z[i - (i % 2)] + (i % 7) - 3);
      let next = 0;
      for (let i = 0; i + 1 < count; i += 2) if (Math.abs(paired[i] - paired[i + 1]) <= 2 * beta) next++;
      expect(rate(next, count / 2)).toBe(1);
      const reused = z.map((value, i) => value + ((i * 31) % (2 * beta)) - beta);
      let close = 0;
      for (let i = 0; i < count; i++) if (Math.abs(z[i] - reused[i]) <= 2 * beta) close++;
      expect(rate(close, count)).toBe(1);
    });
  });
}
