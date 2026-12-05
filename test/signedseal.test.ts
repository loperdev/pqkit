import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import { TYPE_SIGNED_SEALED } from '../src/format.js';
import {
  SEAL_OVERHEAD,
  SIGNATURE_LENGTH,
  SIGNED_SEAL_OVERHEAD,
  bytesToString,
  generateEncryptionKeys,
  generateSigningKeys,
  inspect,
  open,
  openSigned,
  seal,
  sealSigned,
  sign,
  verify,
} from '../src/index.js';
import { openWith, sealWith } from '../src/seal.js';

const FAILED = 'could not open: wrong key, wrong sender, wrong context, or the data was changed';
const raw = (key: string) => Uint8Array.from(Buffer.from(key.slice(key.indexOf(':') + 1), 'base64url')).subarray(1);

for (const strength of ['standard', 'high'] as const) {
  describe(`sign and seal in one step (${strength})`, () => {
    const hash = strength === 'standard' ? sha256 : sha512;
    const alice = generateSigningKeys({ strength });
    const mallory = generateSigningKeys({ strength });
    const bob = generateEncryptionKeys({ strength });
    const carol = generateEncryptionKeys({ strength });
    const blob = sealSigned('wire 10 to bob', bob.publicKey, alice.secretKey, { context: 'payments' });

    it('round-trips text and bytes, with a fixed overhead', () => {
      expect(bytesToString(openSigned(blob, bob.secretKey, alice.publicKey, { context: 'payments' }))).toBe('wire 10 to bob');
      const bytes = Uint8Array.of(0, 255, 1, 2);
      const sealed = sealSigned(bytes, bob.publicKey, alice.secretKey);
      expect(openSigned(sealed, bob.secretKey, alice.publicKey)).toEqual(bytes);
      expect(sealed.length).toBe(bytes.length + SIGNED_SEAL_OVERHEAD[strength]);
      expect(SIGNED_SEAL_OVERHEAD[strength]).toBe(SEAL_OVERHEAD[strength] + SIGNATURE_LENGTH[strength]);
      expect(openSigned(sealSigned('', bob.publicKey, alice.secretKey), bob.secretKey, alice.publicKey).length).toBe(0);
      expect(inspect(blob)).toMatchObject({ type: 'signed-sealed', version: 1, strength });
    });

    it('refuses the wrong sender, recipient or context with one error', () => {
      expect(() => openSigned(blob, bob.secretKey, mallory.publicKey, { context: 'payments' })).toThrow(FAILED);
      expect(() => openSigned(blob, carol.secretKey, alice.publicKey, { context: 'payments' })).toThrow(FAILED);
      expect(() => openSigned(blob, bob.secretKey, alice.publicKey, { context: 'refunds' })).toThrow(FAILED);
      expect(() => openSigned(blob, bob.secretKey, alice.publicKey)).toThrow(FAILED);
    });

    it('is not interchangeable with plain sealed data', () => {
      expect(() => open(blob, bob.secretKey, { context: 'payments' })).toThrow(/signed and sealed message/);
      const plain = seal('unsigned', bob.publicKey);
      expect(() => openSigned(plain, bob.secretKey, alice.publicKey)).toThrow(/got a pqkit sealed message/);
      const relabelled = Uint8Array.from(plain);
      relabelled[4] = TYPE_SIGNED_SEALED;
      expect(() => openSigned(relabelled, bob.secretKey, alice.publicKey)).toThrow();
      const downgraded = Uint8Array.from(blob);
      downgraded[4] = 1;
      expect(() => open(downgraded, bob.secretKey, { context: 'payments' })).toThrow();
    });

    it('refuses a change to any sampled byte', () => {
      for (let i = 0; i < blob.length; i += strength === 'standard' ? 29 : 67) {
        const changed = Uint8Array.from(blob);
        changed[i] ^= 4;
        expect(() => openSigned(changed, bob.secretKey, alice.publicKey, { context: 'payments' }), `byte ${i}`).toThrow();
      }
      expect(() => openSigned(blob.subarray(0, blob.length - 1), bob.secretKey, alice.publicKey, { context: 'payments' })).toThrow();
      expect(() => openSigned(blob.subarray(0, SEAL_OVERHEAD[strength] + 10), bob.secretKey, alice.publicKey)).toThrow(/cut short/);
    });

    it('the recipient cannot forward the signed message to someone else as if it were for them', () => {
      const context = new TextEncoder().encode('payments');
      const sender = hash(raw(alice.publicKey));
      const inner = openWith(TYPE_SIGNED_SEALED, blob, bob.secretKey, context, () => sender, 0).plaintext;
      const suite = strength === 'standard' ? 1 : 2;
      const forwarded = sealWith(TYPE_SIGNED_SEALED, Uint8Array.from(inner), suite, raw(carol.publicKey), context, sender);
      expect(() => openSigned(forwarded, carol.secretKey, alice.publicKey, { context: 'payments' })).toThrow(FAILED);
      // Nor can it be moved to another context for the same recipient.
      const other = new TextEncoder().encode('refunds');
      const moved = sealWith(TYPE_SIGNED_SEALED, Uint8Array.from(inner), suite, raw(bob.publicKey), other, sender);
      expect(() => openSigned(moved, bob.secretKey, alice.publicKey, { context: 'refunds' })).toThrow(FAILED);
    });

    it('the signature inside is not a plain signature on the message', () => {
      const context = new TextEncoder().encode('payments');
      const inner = openWith(TYPE_SIGNED_SEALED, blob, bob.secretKey, context, () => hash(raw(alice.publicKey)), 0).plaintext;
      const signature = inner.subarray(0, SIGNATURE_LENGTH[strength]);
      expect(verify(signature, 'wire 10 to bob', alice.publicKey)).toBe(false);
      expect(verify(signature, 'wire 10 to bob', alice.publicKey, { context: 'payments' })).toBe(false);
      expect(verify(signature, 'wire 10 to bob', alice.publicKey, { context: 'pqkit/v1/signed-seal' })).toBe(false);
    });

    it('a plain signature cannot be wrapped into a signed and sealed message', () => {
      const signature = sign('wire 10 to bob', alice.secretKey);
      const inner = new Uint8Array(signature.length + 14);
      inner.set(signature);
      inner.set(new TextEncoder().encode('wire 10 to bob'), signature.length);
      const forged = sealWith(TYPE_SIGNED_SEALED, inner, strength === 'standard' ? 1 : 2, raw(bob.publicKey), new Uint8Array(0), hash(raw(alice.publicKey)));
      expect(() => openSigned(forged, bob.secretKey, alice.publicKey)).toThrow(FAILED);
    });

    it('rejects wrong kinds of key and mixed strengths clearly', () => {
      const otherStrength = strength === 'standard' ? 'high' : 'standard';
      expect(() => sealSigned('x', bob.publicKey, generateSigningKeys({ strength: otherStrength }).secretKey)).toThrow(/must match/);
      expect(() => openSigned(blob, bob.secretKey, generateSigningKeys({ strength: otherStrength }).publicKey, { context: 'payments' })).toThrow(/must match/);
      expect(() => sealSigned('x', alice.publicKey, alice.secretKey)).toThrow(/expected an encryption public key/);
      expect(() => sealSigned('x', bob.publicKey, bob.secretKey)).toThrow(/expected a signing secret key/);
      expect(() => openSigned(blob, bob.secretKey, bob.publicKey)).toThrow(/expected a signing public key/);
      expect(() => openSigned('nope' as unknown as Uint8Array, bob.secretKey, alice.publicKey)).toThrow(/must be a Uint8Array/);
    });

    it('never repeats', () => {
      const again = sealSigned('wire 10 to bob', bob.publicKey, alice.secretKey, { context: 'payments' });
      expect(Buffer.from(again).equals(Buffer.from(blob))).toBe(false);
    });
  });
}
