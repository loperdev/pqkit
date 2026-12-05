import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  bytesToString,
  fromBase64Url,
  generateEncryptionKeys,
  generateSigningKeys,
  inspect,
  open,
  openSigned,
  PqkitError,
  seal,
  SEAL_OVERHEAD,
  sign,
  SIGNATURE_LENGTH,
  verify,
} from '../src/index.js';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

const KEM_CIPHERTEXT = 1665;
const CURVE_SIGNATURE = 114;

function flipped(bytes: Uint8Array, index: number): Uint8Array {
  const copy = bytes.slice();
  copy[index] ^= 1;
  return copy;
}

describe('high strength: seal and open', () => {
  const keys = generateEncryptionKeys({ strength: 'high' });
  const other = generateEncryptionKeys({ strength: 'high' });
  const standard = generateEncryptionKeys();

  it('round-trips and reports its algorithms', () => {
    const sealed = seal('héllo ✓', keys.publicKey);
    expect(bytesToString(open(sealed, keys.secretKey))).toBe('héllo ✓');
    expect(sealed.length).toBe(new TextEncoder().encode('héllo ✓').length + SEAL_OVERHEAD.high);
    expect(SEAL_OVERHEAD.high).toBe(1719);
    expect(inspect(sealed)).toMatchObject({ type: 'sealed', suite: 2, strength: 'high' });
    const large = new Uint8Array(500_000).fill(9);
    expect(open(seal(large, keys.publicKey), keys.secretKey)).toEqual(large);
  });

  it('refuses the wrong key, wrong context and changed data', () => {
    const sealed = seal('secret', keys.publicKey, { context: 'user:42' });
    expect(() => open(sealed, other.secretKey, { context: 'user:42' })).toThrow(/could not open/);
    expect(() => open(sealed, keys.secretKey, { context: 'user:43' })).toThrow(/could not open/);
    const body = 6 + KEM_CIPHERTEXT;
    for (const index of [0, 3, 4, 5, 6, 800, 6 + 1568, 6 + 1569, body - 1, body, sealed.length - 17, sealed.length - 1]) {
      expect(() => open(flipped(sealed, index), keys.secretKey, { context: 'user:42' }), `byte ${index}`).toThrow(PqkitError);
    }
    expect(() => open(sealed.subarray(0, 900), keys.secretKey)).toThrow(/cut short/);
  });

  it('does not mix strengths', () => {
    expect(() => open(seal('x', keys.publicKey), standard.secretKey)).toThrow(/sealed for a high-strength key, but a standard-strength key/);
    expect(() => open(seal('x', standard.publicKey), keys.secretKey)).toThrow(/sealed for a standard-strength key, but a high-strength key/);
    const relabelled = seal('x', standard.publicKey);
    relabelled[5] = 2;
    expect(() => open(relabelled, keys.secretKey)).toThrow(PqkitError);
    expect(() => generateEncryptionKeys({ strength: 'maximum' as never })).toThrow(/standard.*high/);
  });

  it('rejects a point that is not on the curve', () => {
    const sealed = seal('x', keys.publicKey);
    const offCurve = sealed.slice();
    offCurve.fill(0x11, 6 + 1568 + 1, 6 + KEM_CIPHERTEXT);
    expect(() => open(offCurve, keys.secretKey)).toThrow(/could not open/);
  });
});

describe('high strength: sign and verify', () => {
  const keys = generateSigningKeys({ strength: 'high' });
  const other = generateSigningKeys({ strength: 'high' });
  const standard = generateSigningKeys();
  const signature = sign('release 1.2.3', keys.secretKey);

  it('accepts a real signature and rejects changes', () => {
    expect(signature.length).toBe(SIGNATURE_LENGTH.high);
    expect(SIGNATURE_LENGTH.high).toBe(4747);
    expect(inspect(signature)?.algorithms).toBe('Ed448 + ML-DSA-87');
    expect(verify(signature, 'release 1.2.3', keys.publicKey)).toBe(true);
    expect(verify(signature, 'release 1.2.4', keys.publicKey)).toBe(false);
    expect(verify(signature, 'release 1.2.3', other.publicKey)).toBe(false);
    expect(verify(signature, 'release 1.2.3', keys.publicKey, { context: 'licence' })).toBe(false);
    const scoped = sign('release 1.2.3', keys.secretKey, { context: 'licence' });
    expect(verify(scoped, 'release 1.2.3', keys.publicKey, { context: 'licence' })).toBe(true);
  });

  it('needs both halves of the hybrid to be valid', () => {
    const otherSignature = sign('release 1.2.3', other.secretKey);
    const split = 6 + CURVE_SIGNATURE;
    const classicalOnly = signature.slice();
    classicalOnly.set(otherSignature.subarray(split), split);
    const quantumSafeOnly = signature.slice();
    quantumSafeOnly.set(otherSignature.subarray(6, split), 6);
    expect(verify(classicalOnly, 'release 1.2.3', keys.publicKey)).toBe(false);
    expect(verify(quantumSafeOnly, 'release 1.2.3', keys.publicKey)).toBe(false);
    for (const index of [0, 5, 6, split - 1, split, 3000, signature.length - 1]) {
      expect(verify(flipped(signature, index), 'release 1.2.3', keys.publicKey), `byte ${index}`).toBe(false);
    }
  });

  it('does not mix strengths', () => {
    expect(verify(signature, 'release 1.2.3', standard.publicKey)).toBe(false);
    expect(verify(sign('release 1.2.3', standard.secretKey), 'release 1.2.3', keys.publicKey)).toBe(false);
  });
});

describe('high strength: format stability', () => {
  it('still reads blobs made when the suite was added', () => {
    const { message, context } = vectors;
    const { encryption, signing } = vectors.high;
    expect(bytesToString(open(fromBase64Url(encryption.sealed), encryption.secretKey))).toBe(message);
    expect(bytesToString(open(fromBase64Url(encryption.sealedWithContext), encryption.secretKey, { context }))).toBe(message);
    expect(verify(fromBase64Url(signing.signature), message, signing.publicKey)).toBe(true);
    expect(verify(fromBase64Url(signing.signatureWithContext), message, signing.publicKey, { context })).toBe(true);
    expect(verify(fromBase64Url(signing.signatureWithContext), message, signing.publicKey)).toBe(false);
    const { blob, blobWithContext } = vectors.high.signedSealed;
    expect(bytesToString(openSigned(fromBase64Url(blob), encryption.secretKey, signing.publicKey))).toBe(message);
    expect(bytesToString(openSigned(fromBase64Url(blobWithContext), encryption.secretKey, signing.publicKey, { context }))).toBe(message);
  });
});
