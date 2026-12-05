import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  bytesToString,
  fromBase64Url,
  generateEncryptionKeys,
  generateSigningKeys,
  inspect,
  keyKind,
  open,
  openSigned,
  PqkitError,
  seal,
  SEAL_OVERHEAD,
  sign,
  SIGNATURE_LENGTH,
  toBase64Url,
  verify,
} from '../src/index.js';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

function flipped(bytes: Uint8Array, index: number): Uint8Array {
  const copy = bytes.slice();
  copy[index] ^= 1;
  return copy;
}

describe('base64url', () => {
  it('round-trips every length', () => {
    for (let length = 0; length < 70; length++) {
      const bytes = Uint8Array.from({ length }, (_, i) => (i * 37 + length) & 0xff);
      expect(fromBase64Url(toBase64Url(bytes))).toEqual(bytes);
    }
  });

  it('matches Node', () => {
    const bytes = Uint8Array.from({ length: 300 }, (_, i) => (i * 131) & 0xff);
    expect(toBase64Url(bytes)).toBe(Buffer.from(bytes).toString('base64url'));
  });

  it('rejects anything that is not canonical', () => {
    for (const bad of ['A', 'AA==', 'AB', 'A+/A', 'AAA ', 'AAé']) {
      expect(() => fromBase64Url(bad), bad).toThrow(PqkitError);
    }
  });
});

describe('seal and open', () => {
  const keys = generateEncryptionKeys();
  const other = generateEncryptionKeys();

  it('round-trips text, bytes, empty and large data', () => {
    expect(bytesToString(open(seal('héllo ✓', keys.publicKey), keys.secretKey))).toBe('héllo ✓');
    const bytes = Uint8Array.from({ length: 1000 }, (_, i) => i & 0xff);
    expect(open(seal(bytes, keys.publicKey), keys.secretKey)).toEqual(bytes);
    expect(open(seal('', keys.publicKey), keys.secretKey).length).toBe(0);
    const large = new Uint8Array(1_000_000).fill(7);
    expect(open(seal(large, keys.publicKey), keys.secretKey)).toEqual(large);
  });

  it('adds a fixed overhead and never repeats', () => {
    const first = seal('same message', keys.publicKey);
    const second = seal('same message', keys.publicKey);
    expect(first.length).toBe('same message'.length + SEAL_OVERHEAD.standard);
    expect(SEAL_OVERHEAD.standard).toBe(1174);
    expect(toBase64Url(first)).not.toBe(toBase64Url(second));
  });

  it('refuses the wrong key', () => {
    expect(() => open(seal('secret', keys.publicKey), other.secretKey)).toThrow(/could not open/);
  });

  it('refuses data changed anywhere', () => {
    const sealed = seal('secret', keys.publicKey);
    for (const index of [0, 3, 4, 5, 6, 600, 1125, 1126, sealed.length - 17, sealed.length - 1]) {
      expect(() => open(flipped(sealed, index), keys.secretKey), `byte ${index}`).toThrow(PqkitError);
    }
    expect(() => open(sealed.subarray(0, sealed.length - 1), keys.secretKey)).toThrow(PqkitError);
    expect(() => open(sealed.subarray(0, 500), keys.secretKey)).toThrow(/cut short/);
    expect(() => open(new Uint8Array(0), keys.secretKey)).toThrow(/not pqkit/);
  });

  it('binds the context', () => {
    const sealed = seal('secret', keys.publicKey, { context: 'user:42' });
    expect(bytesToString(open(sealed, keys.secretKey, { context: 'user:42' }))).toBe('secret');
    expect(() => open(sealed, keys.secretKey, { context: 'user:43' })).toThrow(/could not open/);
    expect(() => open(sealed, keys.secretKey)).toThrow(/could not open/);
  });

  it('explains key mix-ups without echoing the key', () => {
    const signing = generateSigningKeys();
    expect(() => seal('x', keys.secretKey)).toThrow(/expected an encryption public key, got an encryption secret key/);
    expect(() => seal('x', signing.publicKey)).toThrow(/got a signing public key/);
    expect(() => open(seal('x', keys.publicKey), keys.publicKey)).toThrow(/got an encryption public key/);
    expect(() => seal('x', 'not a key')).toThrow(PqkitError);
    expect(() => seal('x', `${keys.publicKey.slice(0, -8)}`)).toThrow(/damaged/);
    try {
      seal('x', keys.secretKey);
    } catch (error) {
      expect((error as Error).message).not.toContain(keys.secretKey.slice(20, 40));
    }
  });
});

describe('sign and verify', () => {
  const keys = generateSigningKeys();
  const other = generateSigningKeys();
  const signature = sign('release 1.2.3', keys.secretKey);

  it('accepts a real signature', () => {
    expect(signature.length).toBe(SIGNATURE_LENGTH.standard);
    expect(verify(signature, 'release 1.2.3', keys.publicKey)).toBe(true);
    expect(verify(sign(new Uint8Array([1, 2, 3]), keys.secretKey), new Uint8Array([1, 2, 3]), keys.publicKey)).toBe(true);
  });

  it('rejects a changed message, key or context', () => {
    expect(verify(signature, 'release 1.2.4', keys.publicKey)).toBe(false);
    expect(verify(signature, 'release 1.2.3', other.publicKey)).toBe(false);
    expect(verify(signature, 'release 1.2.3', keys.publicKey, { context: 'licence' })).toBe(false);
    const scoped = sign('release 1.2.3', keys.secretKey, { context: 'licence' });
    expect(verify(scoped, 'release 1.2.3', keys.publicKey, { context: 'licence' })).toBe(true);
    expect(verify(scoped, 'release 1.2.3', keys.publicKey)).toBe(false);
  });

  it('needs both halves of the hybrid to be valid', () => {
    const otherSignature = sign('release 1.2.3', other.secretKey);
    const classicalOnly = signature.slice();
    classicalOnly.set(otherSignature.subarray(70), 70);
    const quantumSafeOnly = signature.slice();
    quantumSafeOnly.set(otherSignature.subarray(6, 70), 6);
    expect(verify(classicalOnly, 'release 1.2.3', keys.publicKey)).toBe(false);
    expect(verify(quantumSafeOnly, 'release 1.2.3', keys.publicKey)).toBe(false);
    for (const index of [0, 5, 6, 69, 70, 2000, signature.length - 1]) {
      expect(verify(flipped(signature, index), 'release 1.2.3', keys.publicKey), `byte ${index}`).toBe(false);
    }
  });

  it('returns false for malformed signatures and throws for malformed keys', () => {
    expect(verify(new Uint8Array(0), 'x', keys.publicKey)).toBe(false);
    expect(verify(signature.subarray(1), 'release 1.2.3', keys.publicKey)).toBe(false);
    expect(() => verify(signature, 'release 1.2.3', keys.secretKey)).toThrow(/got a signing secret key/);
    expect(() => sign('x', keys.publicKey)).toThrow(/got a signing public key/);
    expect(() => sign('x', keys.secretKey, { context: 'c'.repeat(256) })).toThrow(/255/);
  });
});

describe('format', () => {
  it('describes what made a blob', () => {
    const keys = generateEncryptionKeys();
    expect(inspect(seal('x', keys.publicKey))).toMatchObject({ type: 'sealed', version: 1, suite: 1 });
    expect(inspect(sign('x', generateSigningKeys().secretKey))?.algorithms).toBe('Ed25519 + ML-DSA-65');
    expect(inspect(new Uint8Array([1, 2, 3, 4, 5, 6, 7]))).toBeNull();
    expect(keyKind(keys.publicKey)).toBe('enc-pub');
    expect(keyKind('hello')).toBeNull();
  });

  it('will not confuse a signature with sealed data', () => {
    const encryption = generateEncryptionKeys();
    const signature = sign('x', generateSigningKeys().secretKey);
    expect(() => open(signature, encryption.secretKey)).toThrow(/got a pqkit signature/);
  });

  it('reports a newer format version instead of failing vaguely', () => {
    const keys = generateEncryptionKeys();
    const sealed = seal('x', keys.publicKey);
    sealed[3] = 9;
    expect(() => open(sealed, keys.secretKey)).toThrow(/Upgrade pqkit/);
  });

  it('still reads blobs made by version 0.1.0', () => {
    const { encryption, signing, message, context } = vectors;
    expect(bytesToString(open(fromBase64Url(encryption.sealed), encryption.secretKey))).toBe(message);
    expect(bytesToString(open(fromBase64Url(encryption.sealedWithContext), encryption.secretKey, { context }))).toBe(message);
    expect(verify(fromBase64Url(signing.signature), message, signing.publicKey)).toBe(true);
    expect(verify(fromBase64Url(signing.signatureWithContext), message, signing.publicKey, { context })).toBe(true);
    expect(verify(fromBase64Url(signing.signatureWithContext), message, signing.publicKey)).toBe(false);
    const { blob, blobWithContext } = vectors.signedSealed;
    expect(bytesToString(openSigned(fromBase64Url(blob), encryption.secretKey, signing.publicKey))).toBe(message);
    expect(bytesToString(openSigned(fromBase64Url(blobWithContext), encryption.secretKey, signing.publicKey, { context }))).toBe(message);
  });
});
