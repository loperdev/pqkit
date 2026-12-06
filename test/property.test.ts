import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  PqkitError,
  SEAL_OVERHEAD,
  SIGNATURE_LENGTH,
  bytesToString,
  fromBase64Url,
  generateEncryptionKeys,
  generateSigningKeys,
  inspect,
  keyKind,
  open,
  seal,
  sign,
  toBase64Url,
  verify,
} from '../src/index.js';
import { scanText } from '../src/scan.js';

// Property tests: fast-check generates the inputs, and shrinks any failure to the
// smallest input that still fails. Each property is a statement that must hold for
// every input, not for a handful of examples.

const strengths = ['standard', 'high'] as const;
const keys = Object.fromEntries(strengths.map((strength) => [strength, { encryption: generateEncryptionKeys({ strength }), signing: generateSigningKeys({ strength }), otherEncryption: generateEncryptionKeys({ strength }), otherSigning: generateSigningKeys({ strength }) }]));
const strength = fc.constantFrom(...strengths);
const bytes = (maxLength = 2048) => fc.uint8Array({ maxLength });
const context = fc.option(fc.string({ maxLength: 60, unit: 'binary' }).filter((text) => text.isWellFormed() && new TextEncoder().encode(text).length <= 255), { nil: undefined });
const withContext = (value: string | undefined) => (value === undefined ? undefined : { context: value });
const anything = fc.anything({ withBigInt: true, withTypedArray: true, withNullPrototype: true, withDate: true, withMap: true, withSet: true });

function refuses(action: () => unknown): boolean {
  try {
    action();
    return false;
  } catch (error) {
    if (!(error instanceof PqkitError)) throw error;
    return true;
  }
}

describe('properties', { timeout: 600_000 }, () => {
  it('base64url round-trips every byte string, and decoding accepts only what encoding produces', () => {
    fc.assert(fc.property(bytes(600), (data) => Buffer.from(fromBase64Url(toBase64Url(data))).equals(Buffer.from(data)) && toBase64Url(data) === Buffer.from(data).toString('base64url')), { numRuns: 2000 });
    fc.assert(
      fc.property(fc.string({ maxLength: 80, unit: 'binary' }), (text) => {
        let decoded: Uint8Array;
        try {
          decoded = fromBase64Url(text);
        } catch (error) {
          return error instanceof PqkitError;
        }
        return toBase64Url(decoded) === text;
      }),
      { numRuns: 5000 },
    );
  });

  it('text survives encryption exactly, including byte-order marks and unusual characters', () => {
    fc.assert(
      fc.property(strength, fc.string({ maxLength: 300, unit: 'binary' }).filter((text) => text.isWellFormed()), (level, text) => {
        const pair = keys[level].encryption;
        return bytesToString(open(seal(text, pair.publicKey), pair.secretKey)) === text;
      }),
      { numRuns: 300 },
    );
  });

  it('sealed data opens to the same bytes, only with the same key and context, and has the documented size', () => {
    fc.assert(
      fc.property(strength, bytes(), context, context, (level, data, used, tried) => {
        const { encryption, otherEncryption } = keys[level];
        const sealed = seal(data, encryption.publicKey, withContext(used));
        expect(sealed.length).toBe(data.length + SEAL_OVERHEAD[level]);
        expect(Buffer.from(open(sealed, encryption.secretKey, withContext(used))).equals(Buffer.from(data))).toBe(true);
        expect(refuses(() => open(sealed, otherEncryption.secretKey, withContext(used)))).toBe(true);
        if ((tried ?? '') !== (used ?? '')) expect(refuses(() => open(sealed, encryption.secretKey, withContext(tried)))).toBe(true);
        return true;
      }),
      { numRuns: 150 },
    );
  });

  it('no single changed, removed or added byte of sealed data is accepted', () => {
    fc.assert(
      fc.property(strength, bytes(200), fc.nat(), fc.integer({ min: 1, max: 255 }), fc.constantFrom('change', 'cut', 'grow', 'insert'), (level, data, where, mask, how) => {
        const { encryption } = keys[level];
        const sealed = seal(data, encryption.publicKey);
        const at = where % sealed.length;
        let changed: Uint8Array;
        if (how === 'change') {
          changed = Uint8Array.from(sealed);
          changed[at] ^= mask;
        } else if (how === 'cut') changed = sealed.subarray(0, at);
        else if (how === 'grow') changed = Uint8Array.from([...sealed, mask]);
        else changed = Uint8Array.from([...sealed.subarray(0, at), mask, ...sealed.subarray(at)]);
        return refuses(() => open(changed, encryption.secretKey));
      }),
      { numRuns: 400 },
    );
  });

  it('a signature verifies only for the same message, key and context, and has the documented size', () => {
    fc.assert(
      fc.property(strength, bytes(), bytes(), context, context, (level, message, another, used, tried) => {
        const { signing, otherSigning } = keys[level];
        const signature = sign(message, signing.secretKey, withContext(used));
        expect(signature.length).toBe(SIGNATURE_LENGTH[level]);
        expect(verify(signature, message, signing.publicKey, withContext(used))).toBe(true);
        expect(verify(signature, message, otherSigning.publicKey, withContext(used))).toBe(false);
        if (!Buffer.from(message).equals(Buffer.from(another))) expect(verify(signature, another, signing.publicKey, withContext(used))).toBe(false);
        if ((tried ?? '') !== (used ?? '')) expect(verify(signature, message, signing.publicKey, withContext(tried))).toBe(false);
        return true;
      }),
      { numRuns: 40 },
    );
  });

  it('no single changed, removed or added byte of a signature is accepted', () => {
    const signed = Object.fromEntries(strengths.map((level) => [level, sign('fixed message', keys[level].signing.secretKey)]));
    fc.assert(
      fc.property(strength, fc.nat(), fc.integer({ min: 1, max: 255 }), fc.constantFrom('change', 'cut', 'grow'), (level, where, mask, how) => {
        const signature = signed[level];
        const at = where % signature.length;
        let changed: Uint8Array;
        if (how === 'change') {
          changed = Uint8Array.from(signature);
          changed[at] ^= mask;
        } else if (how === 'cut') changed = signature.subarray(0, at);
        else changed = Uint8Array.from([...signature, mask]);
        return verify(changed, 'fixed message', keys[level].signing.publicKey) === false;
      }),
      { numRuns: 400 },
    );
  });

  it('arbitrary values of any type never crash, hang or get accepted', () => {
    const { encryption, signing } = keys.standard;
    const sealed = seal('x', encryption.publicKey);
    const signature = sign('x', signing.secretKey);
    fc.assert(
      fc.property(anything, anything, anything, (a, b, c) => {
        const any = (value: unknown) => value as never;
        expect(refuses(() => open(any(a), any(b), any(c))) || refuses(() => open(any(a), encryption.secretKey))).toBe(true);
        expect(refuses(() => open(sealed, any(a)))).toBe(true);
        expect(refuses(() => sign('x', any(a)))).toBe(true);
        if (typeof a !== 'string') expect(refuses(() => seal('x', any(a)))).toBe(true);
        let accepted = false;
        try {
          accepted = verify(any(a), any(b), signing.publicKey) || verify(signature, 'x', any(a)) || (a !== undefined && a !== null && verify(signature, 'x', signing.publicKey, any(a)));
        } catch (error) {
          if (!(error instanceof PqkitError)) throw error;
        }
        expect(accepted).toBe(false);
        inspect(any(a));
        refuses(() => keyKind(any(a)));
        return true;
      }),
      { numRuns: 1500 },
    );
  });

  it('random text is never mistaken for a key, and random bytes are never opened or verified', () => {
    const { encryption, signing } = keys.standard;
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), bytes(5000), (text, data) => {
        expect(refuses(() => seal('x', text))).toBe(true);
        expect(refuses(() => seal('x', `pqkit-v1-enc-pub:${text}`))).toBe(true);
        expect(refuses(() => open(data, encryption.secretKey))).toBe(true);
        const framed = Uint8Array.from([0x50, 0x51, 0x4b, 1, 2, 1, ...data.subarray(0, 3373)]);
        return verify(data, 'x', signing.publicKey) === false && verify(framed, 'x', signing.publicKey) === false;
      }),
      { numRuns: 300 },
    );
  });

  it('the scanner never crashes, never quotes more than a short excerpt, and always finishes', () => {
    const fragment = fc.constantFrom('createECDH(', 'RSA', "'RS256'", 'ssh-keygen -t rsa', '-----BEGIN PRIVATE KEY-----', 'pqkit-ignore', 'pqkit-v1-enc-sec:', 'ML-KEM', '\r', '\n', '\u2028', '\0', ' ', '\t', '://u:p@h');
    const text = fc.array(fc.oneof(fragment, fc.string({ maxLength: 40, unit: 'binary' }), fc.string({ maxLength: 40 })), { maxLength: 60 }).map((parts) => parts.join(''));
    fc.assert(
      fc.property(text, (source) => {
        const result = scanText(source, 'file.js');
        for (const finding of [...result.findings, ...result.silenced]) {
          expect(finding.excerpt.length).toBeLessThanOrEqual(200);
          expect(finding.line).toBeGreaterThan(0);
        }
        return true;
      }),
      { numRuns: 3000 },
    );
  });

  it('a planted old algorithm is found whatever surrounds it on other lines', () => {
    const noise = fc.array(fc.string({ maxLength: 80 }).map((line) => line.replace(/[\r\n\u2028\u2029\u0085\f\v]/g, ' ').replace(/pqkit-ignore|BEGIN|PRIVATE/gi, '')), { maxLength: 30 });
    fc.assert(
      fc.property(noise, noise, fc.constantFrom("crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", "crypto.createECDH('secp256k1')", "jwt.sign(payload, key, { algorithm: 'RS256' })"), (before, after, planted) => {
        const result = scanText([...before, planted, ...after].join('\n'), 'file.js');
        const here = (finding: { line: number }) => finding.line === before.length + 1;
        // Only an open block comment above may move it, and then it is still listed.
        if (before.some((line) => line.includes('/*'))) return result.findings.some(here) || result.commented.some(here);
        return result.findings.some(here);
      }),
      { numRuns: 1500 },
    );
  });
});
