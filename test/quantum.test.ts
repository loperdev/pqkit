import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { p384 } from '@noble/curves/nist.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024, ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import { generateEncryptionKeys, generateSigningKeys, open, seal, sign, verify } from '../src/index.js';

// Models an attacker with a large quantum computer: every classical private key
// (X25519, P-384, Ed25519, Ed448) is handed over, as Shor's algorithm would recover it
// from the public key. The mirror case hands over the lattice keys instead.

const text = (value: string) => new TextEncoder().encode(value);
const raw = (key: string) => Uint8Array.from(Buffer.from(key.slice(key.indexOf(':') + 1), 'base64url')).subarray(1);
const LATTICE = { context: new TextEncoder().encode('pqkit/v1/sign') };
const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));

const SEAL = {
  standard: {
    suite: 1, hash: sha256, lattice: ml_kem768, latticePublic: 1184, latticeCiphertext: 1088, curveSeed: 32, label: '\\.//^\\',
    curveSecret: (seed: Uint8Array) => seed,
    curveShared: (secret: Uint8Array, point: Uint8Array) => x25519.getSharedSecret(secret, point),
  },
  high: {
    suite: 2, hash: sha512, lattice: ml_kem1024, latticePublic: 1568, latticeCiphertext: 1568, curveSeed: 48, label: 'MLKEM1024-P384',
    curveSecret: (seed: Uint8Array) => seed,
    curveShared: (secret: Uint8Array, point: Uint8Array) => p384.getSharedSecret(secret, point).subarray(1),
  },
} as const;

const SIGN = {
  standard: { curve: ed25519, lattice: ml_dsa65, curveSeed: 32, curveSignature: 64 },
  high: { curve: ed448, lattice: ml_dsa87, curveSeed: 57, curveSignature: 114 },
} as const;

for (const strength of ['standard', 'high'] as const) {
  describe(`quantum attacker, ${strength} strength`, () => {
    const s = SEAL[strength];
    const keys = generateEncryptionKeys({ strength });
    const publicKey = raw(keys.publicKey);
    const expanded = shake256(raw(keys.secretKey), { dkLen: 64 + s.curveSeed });
    const latticeSecret = s.lattice.keygen(expanded.subarray(0, 64)).secretKey;
    const curveSecret = s.curveSecret(expanded.subarray(64));
    const secretMessage = text('harvest now, decrypt later');
    const sealed = seal(secretMessage, keys.publicKey, { context: 'q' });
    const header = sealed.subarray(0, 6);
    const kemCiphertext = sealed.subarray(6, 6 + s.latticeCiphertext + (publicKey.length - s.latticePublic));
    const latticeCiphertext = kemCiphertext.subarray(0, s.latticeCiphertext);
    const curveCiphertext = kemCiphertext.subarray(s.latticeCiphertext);
    const curvePublic = publicKey.subarray(s.latticePublic);
    const commitment = sealed.subarray(6 + kemCiphertext.length, 6 + kemCiphertext.length + 32);
    const body = sealed.subarray(6 + kemCiphertext.length + 32);

    const attempt = (latticeShared: Uint8Array, curveShared: Uint8Array): Uint8Array | null => {
      const shared = sha3_256(concatBytes(latticeShared, curveShared, curveCiphertext, curvePublic, text(s.label)));
      const info = concatBytes(text('pqkit/v1/seal'), header, s.hash(kemCiphertext), s.hash(publicKey), s.hash(text('q')));
      const output = hkdf(s.hash, shared, undefined, info, 64);
      if (!output.subarray(32).every((byte, i) => byte === commitment[i])) return null;
      try {
        return chacha20poly1305(output.subarray(0, 32), new Uint8Array(12), concatBytes(header, text('q'))).decrypt(body);
      } catch {
        return null;
      }
    };

    const trueCurveShared = s.curveShared(curveSecret, curveCiphertext);
    const trueLatticeShared = s.lattice.decapsulate(latticeCiphertext, latticeSecret);

    it('the attack model is faithful: both halves together decrypt', () => {
      expect(header.length).toBe(6);
      expect(attempt(trueLatticeShared, trueCurveShared)).toEqual(secretMessage);
      expect(open(sealed, keys.secretKey, { context: 'q' })).toEqual(secretMessage);
    });

    it('a recorded message stays sealed when the curve key is recovered', () => {
      const other = s.lattice.keygen(random(64)).secretKey;
      const guesses = [
        new Uint8Array(32),
        new Uint8Array(32).fill(0xff),
        trueCurveShared.subarray(0, 32),
        sha3_256(trueCurveShared),
        s.lattice.decapsulate(latticeCiphertext, other),
        ...Array.from({ length: 200 }, () => random(32)),
      ];
      for (const guess of guesses) expect(attempt(guess, trueCurveShared)).toBeNull();
    });

    it('a recorded message stays sealed when only the lattice key is recovered', () => {
      const length = trueCurveShared.length;
      const guesses = [new Uint8Array(length), new Uint8Array(length).fill(0xff), ...Array.from({ length: 200 }, () => random(length))];
      for (const guess of guesses) expect(attempt(trueLatticeShared, guess)).toBeNull();
    });

    it('every bit of the lattice secret changes the message key', () => {
      for (let bit = 0; bit < 256; bit++) {
        const flipped = Uint8Array.from(trueLatticeShared);
        flipped[bit >> 3] ^= 1 << (bit & 7);
        expect(attempt(flipped, trueCurveShared)).toBeNull();
      }
    });

    const g = SIGN[strength];
    const signer = generateSigningKeys({ strength });
    const seeds = raw(signer.secretKey);
    const curveSeed = seeds.subarray(0, g.curveSeed);
    const latticeKeys = g.lattice.keygen(seeds.subarray(g.curveSeed));
    const signerPublic = raw(signer.publicKey);
    const signedBytes = (message: Uint8Array, head: Uint8Array) =>
      concatBytes(text('pqkit/v1/sign'), head, Uint8Array.of(0), (strength === 'standard' ? sha256 : sha512)(signerPublic), sha512(message));
    const genuine = sign('pay alice 10', signer.secretKey);
    const head = genuine.subarray(0, 6);
    const forgedMessage = text('pay mallory 1000000');

    it('the attack model is faithful: both halves together forge', () => {
      const toSign = signedBytes(forgedMessage, head);
      const forged = concatBytes(head, g.curve.sign(toSign, curveSeed), g.lattice.sign(toSign, latticeKeys.secretKey, LATTICE));
      expect(verify(forged, forgedMessage, signer.publicKey)).toBe(true);
    });

    it('no forgery with the curve signing key alone', () => {
      const toSign = signedBytes(forgedMessage, head);
      const curveHalf = g.curve.sign(toSign, curveSeed);
      const latticeLength = genuine.length - 6 - g.curveSignature;
      const own = g.lattice.keygen(random(32));
      const candidates = [
        new Uint8Array(latticeLength),
        genuine.subarray(6 + g.curveSignature),
        sign('pay mallory 1000000 ', signer.secretKey).subarray(6 + g.curveSignature),
        g.lattice.sign(toSign, own.secretKey, LATTICE),
        g.lattice.sign(toSign, own.secretKey),
        ...Array.from({ length: 20 }, () => random(latticeLength)),
      ];
      for (const latticeHalf of candidates) {
        expect(verify(concatBytes(head, curveHalf, latticeHalf), forgedMessage, signer.publicKey)).toBe(false);
      }
    });

    it('no forgery with the lattice signing key alone', () => {
      const toSign = signedBytes(forgedMessage, head);
      const latticeHalf = g.lattice.sign(toSign, latticeKeys.secretKey, LATTICE);
      const own = random(g.curveSeed);
      const candidates = [
        new Uint8Array(g.curveSignature),
        genuine.subarray(6, 6 + g.curveSignature),
        g.curve.sign(toSign, own),
        ...Array.from({ length: 20 }, () => random(g.curveSignature)),
      ];
      for (const curveHalf of candidates) {
        expect(verify(concatBytes(head, curveHalf, latticeHalf), forgedMessage, signer.publicKey)).toBe(false);
      }
    });

    it('a recovered curve key cannot be paired with a substituted lattice key', () => {
      const own = g.lattice.keygen(random(32));
      const swapped = concatBytes(signerPublic.subarray(0, signerPublic.length - own.publicKey.length), own.publicKey);
      const toSign = concatBytes(text('pqkit/v1/sign'), head, Uint8Array.of(0), (strength === 'standard' ? sha256 : sha512)(swapped), sha512(forgedMessage));
      const forged = concatBytes(head, g.curve.sign(toSign, curveSeed), g.lattice.sign(toSign, own.secretKey, LATTICE));
      expect(verify(forged, forgedMessage, signer.publicKey)).toBe(false);
    });

    it('a signature cannot be moved to another suite or a truncated form', () => {
      const otherHead = Uint8Array.from(head);
      otherHead[5] ^= 3;
      expect(verify(concatBytes(otherHead, genuine.subarray(6)), 'pay alice 10', signer.publicKey)).toBe(false);
      expect(verify(genuine.subarray(0, 6 + g.curveSignature), 'pay alice 10', signer.publicKey)).toBe(false);
    });
  });
}

describe('quantum attacker, known limit', () => {
  it('can re-randomise the Ed25519 half of an existing signature, but only for the same message', () => {
    const signer = generateSigningKeys();
    const seed = raw(signer.secretKey).subarray(0, 32);
    const publicKey = raw(signer.publicKey);
    const genuine = sign('pay alice 10', signer.secretKey);
    const head = genuine.subarray(0, 6);
    const toSign = concatBytes(text('pqkit/v1/sign'), head, Uint8Array.of(0), sha256(publicKey), sha512(text('pay alice 10')));
    const Fn = ed25519.Point.Fn;
    const little = (bytes: Uint8Array) => bytes.reduceRight((sum, byte) => (sum << 8n) | BigInt(byte), 0n);
    const digest = sha512(seed);
    const scalarBytes = digest.subarray(0, 32);
    scalarBytes[0] &= 248;
    scalarBytes[31] &= 127;
    scalarBytes[31] |= 64;
    const a = Fn.create(little(scalarBytes));
    const r = Fn.create(little(random(64)));
    const R = ed25519.Point.BASE.multiply(r).toBytes();
    const k = Fn.create(little(sha512(concatBytes(R, publicKey.subarray(0, 32), toSign))));
    const S = Fn.toBytes(Fn.create(r + k * a));
    const second = concatBytes(head, R, S, genuine.subarray(70));
    expect(second).not.toEqual(genuine);
    expect(verify(second, 'pay alice 10', signer.publicKey)).toBe(true);
    expect(verify(second, 'pay alice 11', signer.publicKey)).toBe(false);
  });
});
