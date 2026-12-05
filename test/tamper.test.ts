import { ml_kem1024, ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import { generateEncryptionKeys, generateSigningKeys, open, seal, sign, verify } from '../src/index.js';

// CVE-2026-10097 and CVE-2026-6330 (wolfSSL) were ML-KEM decapsulations that compared
// only part of the ciphertext, which let chosen ciphertexts recover the private key.
// These tests change every byte in turn, so a comparison that skips any range fails.

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i]);

describe('every byte is checked', () => {
  for (const [name, kem] of [['ML-KEM-768', ml_kem768], ['ML-KEM-1024', ml_kem1024]] as const) {
    it(`${name} decapsulation rejects a change to any ciphertext byte`, () => {
      const keys = kem.keygen();
      const { cipherText, sharedSecret } = kem.encapsulate(keys.publicKey);
      const secrets = new Set<string>();
      for (let i = 0; i < cipherText.length; i++) {
        for (const bit of [0x01, 0x80]) {
          const changed = Uint8Array.from(cipherText);
          changed[i] ^= bit;
          const secret = kem.decapsulate(changed, keys.secretKey);
          expect(same(secret, sharedSecret), `byte ${i}`).toBe(false);
          secrets.add(Buffer.from(secret).toString('hex'));
        }
      }
      expect(secrets.size).toBe(cipherText.length * 2);
    });
  }

  for (const strength of ['standard', 'high'] as const) {
    it(`open refuses a change to any byte of a ${strength} sealed message`, () => {
      const keys = generateEncryptionKeys({ strength });
      const sealed = seal('every byte matters', keys.publicKey);
      // The ML-KEM-1024 part is covered byte by byte above, so at high strength it is
      // sampled here; everything after it (P-384 point, commitment, body) is not.
      const sampled = strength === 'high' ? 6 + 1568 : 0;
      for (let i = 0; i < sealed.length; i++) {
        if (i > 6 && i < sampled && i % 16 !== 0) continue;
        const changed = Uint8Array.from(sealed);
        changed[i] ^= 1 << (i % 8);
        expect(() => open(changed, keys.secretKey), `byte ${i}`).toThrow();
      }
    }, 300_000);

    it(`verify refuses a change to any byte of a ${strength} signature`, () => {
      const keys = generateSigningKeys({ strength });
      const signature = sign('every byte matters', keys.secretKey);
      // Every byte at standard strength; at high strength every eighth byte plus both ends,
      // which hold the curve signature and the ML-DSA hint block.
      const step = strength === 'standard' ? 1 : 8;
      for (let i = 0; i < signature.length; i++) {
        if (i % step !== 0 && i > 160 && i < signature.length - 120) continue;
        const changed = Uint8Array.from(signature);
        changed[i] ^= 1 << (i % 8);
        expect(verify(changed, 'every byte matters', keys.publicKey), `byte ${i}`).toBe(false);
      }
    }, 300_000);
  }

  it('signing is hedged: two signatures of one message share no ML-DSA commitment', () => {
    for (const strength of ['standard', 'high'] as const) {
      const keys = generateSigningKeys({ strength });
      const curve = strength === 'standard' ? 64 : 114;
      const first = sign('same message', keys.secretKey).subarray(6 + curve);
      const second = sign('same message', keys.secretKey).subarray(6 + curve);
      expect(same(first.subarray(0, 32), second.subarray(0, 32))).toBe(false);
    }
  });
});

describe('key commitment', () => {
  // Someone who owns two key pairs knows the message key each one derives from the same
  // blob, and ChaCha20-Poly1305 lets them build a body that both keys accept. The stored
  // commitment is what stops that blob opening under both.
  for (const strength of ['standard', 'high'] as const) {
    it(`a ${strength} blob opens under one key only, whatever body the second owner builds`, async () => {
      const { chacha20poly1305 } = await import('@noble/ciphers/chacha.js');
      const { hkdf } = await import('@noble/hashes/hkdf.js');
      const { sha256, sha512 } = await import('@noble/hashes/sha2.js');
      const { concatBytes } = await import('@noble/hashes/utils.js');
      const hybrid = await import('@noble/post-quantum/hybrid.js');
      const [kem, hash, kemLength] = strength === 'standard' ? [hybrid.ml_kem768_x25519, sha256, 1120] as const : [hybrid.ml_kem1024_p384, sha512, 1665] as const;
      const raw = (key: string) => Uint8Array.from(Buffer.from(key.slice(key.indexOf(':') + 1), 'base64url')).subarray(1);
      const first = generateEncryptionKeys({ strength });
      const second = generateEncryptionKeys({ strength });
      const sealed = seal('what the first owner sees', first.publicKey);
      const header = sealed.subarray(0, 6);
      const kemCiphertext = sealed.subarray(6, 6 + kemLength);

      const secondSecret = raw(second.secretKey);
      const info = concatBytes(new TextEncoder().encode('pqkit/v1/seal'), header, hash(kemCiphertext), hash(raw(second.publicKey)), hash(new Uint8Array(0)));
      const output = hkdf(hash, kem.decapsulate(kemCiphertext, secondSecret), undefined, info, 64);
      const body = chacha20poly1305(output.subarray(0, 32), new Uint8Array(12), header).encrypt(new TextEncoder().encode('what the second owner sees'));

      const withSecondCommitment = concatBytes(header, kemCiphertext, output.subarray(32), body);
      expect(new TextDecoder().decode(open(withSecondCommitment, second.secretKey))).toBe('what the second owner sees');
      expect(() => open(withSecondCommitment, first.secretKey)).toThrow();

      const withFirstCommitment = concatBytes(sealed.subarray(0, 6 + kemLength + 32), body);
      expect(() => open(withFirstCommitment, second.secretKey)).toThrow();
      expect(output.subarray(32)).not.toEqual(sealed.subarray(6 + kemLength, 6 + kemLength + 32));
    });

    it(`a ${strength} blob with a valid body and a wrong commitment is refused with the usual error`, () => {
      const keys = generateEncryptionKeys({ strength });
      const sealed = seal('x', keys.publicKey, { context: 'a' });
      const offset = sealed.length - 1 - 16 - 32;
      for (let i = 0; i < 32; i++) {
        const changed = Uint8Array.from(sealed);
        changed[offset + i] ^= 0x10;
        expect(() => open(changed, keys.secretKey, { context: 'a' })).toThrow('could not open: wrong key, wrong context, or the data was changed');
      }
      expect(() => open(sealed, keys.secretKey, { context: 'b' })).toThrow('could not open: wrong key, wrong context, or the data was changed');
    });
  }
});
