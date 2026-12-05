import * as nodeCrypto from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, it } from 'vitest';
import {
  PqkitError,
  bytesToString,
  fromBase64Url,
  generateEncryptionKeys,
  generateSigningKeys,
  open,
  openSigned,
  seal,
  sealSigned,
  sign,
  toBase64Url,
  verify,
} from '../src/index.js';
import type { Strength } from '../src/index.js';

// A second implementation of SPEC.md written against OpenSSL (through node:crypto),
// sharing no code with src/. If the two agree, the spec describes what pqkit does.

const crypto = nodeCrypto as any;

interface ClassicalKem {
  publicKey: Buffer;
  decapsulate(ciphertext: Uint8Array): Buffer;
}

interface Suite {
  id: number;
  latticeKem: string;
  latticeKemPublic: number;
  latticeKemCiphertext: number;
  seedExpansion: number;
  combinerLabel: Buffer;
  hash: string;
  classicalFromSeed(seed: Buffer): ClassicalKem;
  classicalEncapsulate(publicKey: Uint8Array): { ciphertext: Buffer; sharedSecret: Buffer };
  curve: string;
  curveSeed: number;
  curvePublic: number;
  curveSignature: number;
  latticeSignature: string;
  latticePublic: number;
}

function derPrefix(type: string, form: 'spki' | 'pkcs8', tail: number): Buffer {
  const pair = crypto.generateKeyPairSync(type);
  const der: Buffer = form === 'spki' ? pair.publicKey.export({ type: 'spki', format: 'der' }) : pair.privateKey.export({ type: 'pkcs8', format: 'der' });
  return der.subarray(0, der.length - tail);
}

function publicKeyOf(type: string, raw: Uint8Array) {
  return crypto.createPublicKey({ key: Buffer.concat([derPrefix(type, 'spki', raw.length), raw]), format: 'der', type: 'spki' });
}

function privateKeyOf(type: string, seed: Uint8Array) {
  return crypto.createPrivateKey({ key: Buffer.concat([derPrefix(type, 'pkcs8', seed.length), seed]), format: 'der', type: 'pkcs8' });
}

function rawPublic(privateKey: unknown, length: number): Buffer {
  const der: Buffer = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  return der.subarray(der.length - length);
}

const SUITES: Record<Strength, Suite> = {
  standard: {
    id: 1,
    latticeKem: 'ml-kem-768',
    latticeKemPublic: 1184,
    latticeKemCiphertext: 1088,
    seedExpansion: 96,
    combinerLabel: Buffer.from('\\.//^\\'),
    hash: 'sha256',
    classicalFromSeed(seed) {
      const privateKey = privateKeyOf('x25519', seed);
      return {
        publicKey: rawPublic(privateKey, 32),
        decapsulate: (ciphertext) => crypto.diffieHellman({ privateKey, publicKey: publicKeyOf('x25519', ciphertext) }),
      };
    },
    classicalEncapsulate(publicKey) {
      const ephemeral = crypto.generateKeyPairSync('x25519');
      return {
        ciphertext: rawPublic(ephemeral.privateKey, 32),
        sharedSecret: crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: publicKeyOf('x25519', publicKey) }),
      };
    },
    curve: 'ed25519',
    curveSeed: 32,
    curvePublic: 32,
    curveSignature: 64,
    latticeSignature: 'ml-dsa-65',
    latticePublic: 1952,
  },
  high: {
    id: 2,
    latticeKem: 'ml-kem-1024',
    latticeKemPublic: 1568,
    latticeKemCiphertext: 1568,
    seedExpansion: 112,
    combinerLabel: Buffer.from('MLKEM1024-P384'),
    hash: 'sha512',
    classicalFromSeed(seed) {
      const ecdh = crypto.createECDH('secp384r1');
      ecdh.setPrivateKey(seed);
      return { publicKey: ecdh.getPublicKey(), decapsulate: (ciphertext) => ecdh.computeSecret(ciphertext) };
    },
    classicalEncapsulate(publicKey) {
      const ecdh = crypto.createECDH('secp384r1');
      ecdh.generateKeys();
      return { ciphertext: ecdh.getPublicKey(), sharedSecret: ecdh.computeSecret(publicKey) };
    },
    curve: 'ed448',
    curveSeed: 57,
    curvePublic: 57,
    curveSignature: 114,
    latticeSignature: 'ml-dsa-87',
    latticePublic: 2592,
  },
};

const supported = (() => {
  try {
    for (const type of ['ml-kem-768', 'ml-kem-1024', 'ml-dsa-65', 'ml-dsa-87', 'ed448']) crypto.generateKeyPairSync(type);
    return typeof crypto.decapsulate === 'function' && typeof crypto.encapsulate === 'function';
  } catch {
    return false;
  }
})();

const header = (type: number, suite: Suite) => Buffer.from([0x50, 0x51, 0x4b, 1, type, suite.id]);
const digest = (name: string, data: Uint8Array | string): Buffer => crypto.createHash(name).update(data).digest();

function rawKey(text: string, suite: Suite): Buffer {
  const raw = Buffer.from(fromBase64Url(text.split(':')[1]));
  expect(raw[0]).toBe(suite.id);
  return raw.subarray(1);
}

function combine(suite: Suite, latticeSecret: Buffer, classicalSecret: Buffer, classicalCiphertext: Uint8Array, classicalPublic: Uint8Array): Buffer {
  return digest('sha3-256', Buffer.concat([latticeSecret, classicalSecret, classicalCiphertext, classicalPublic, suite.combinerLabel]));
}

function sealKeys(suite: Suite, type: number, sharedSecret: Buffer, kemCiphertext: Uint8Array, publicKey: Uint8Array, context: string, sender: Buffer): { key: Buffer; commitment: Buffer } {
  const info = Buffer.concat([Buffer.from('pqkit/v1/seal'), header(type, suite), digest(suite.hash, kemCiphertext), digest(suite.hash, publicKey), digest(suite.hash, context), sender]);
  const output = Buffer.from(crypto.hkdfSync(suite.hash, sharedSecret, Buffer.alloc(0), info, 64));
  return { key: output.subarray(0, 32), commitment: output.subarray(32) };
}

function opensslOpen(suite: Suite, sealed: Uint8Array, secretKeyText: string, context = '', type = 1, sender = Buffer.alloc(0)): Buffer {
  if (!Buffer.from(sealed.subarray(0, 6)).equals(header(type, suite))) throw new Error('wrong header');
  const expanded: Buffer = crypto.createHash('shake256', { outputLength: suite.seedExpansion }).update(rawKey(secretKeyText, suite)).digest();
  const latticePrivate = privateKeyOf(suite.latticeKem, expanded.subarray(0, 64));
  const classical = suite.classicalFromSeed(expanded.subarray(64));
  const publicKey = Buffer.concat([rawPublic(latticePrivate, suite.latticeKemPublic), classical.publicKey]);
  const kemLength = suite.latticeKemCiphertext + classical.publicKey.length;
  const kemCiphertext = sealed.subarray(6, 6 + kemLength);
  const classicalCiphertext = kemCiphertext.subarray(suite.latticeKemCiphertext);
  const latticeSecret: Buffer = crypto.decapsulate(latticePrivate, kemCiphertext.subarray(0, suite.latticeKemCiphertext));
  const shared = combine(suite, latticeSecret, classical.decapsulate(classicalCiphertext), classicalCiphertext, classical.publicKey);
  const { key, commitment } = sealKeys(suite, type, shared, kemCiphertext, publicKey, context, sender);
  if (!crypto.timingSafeEqual(commitment, sealed.subarray(6 + kemLength, 6 + kemLength + 32))) throw new Error('commitment does not match');
  const body = sealed.subarray(6 + kemLength + 32);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, Buffer.alloc(12), { authTagLength: 16 });
  decipher.setAAD(Buffer.concat([sealed.subarray(0, 6), Buffer.from(context)]));
  decipher.setAuthTag(body.subarray(body.length - 16));
  return Buffer.concat([decipher.update(body.subarray(0, body.length - 16)), decipher.final()]);
}

function opensslSeal(suite: Suite, plaintext: string | Uint8Array, publicKeyText: string, context = '', type = 1, sender = Buffer.alloc(0)): Uint8Array {
  const publicKey = rawKey(publicKeyText, suite);
  const classicalPublic = publicKey.subarray(suite.latticeKemPublic);
  const lattice = crypto.encapsulate(publicKeyOf(suite.latticeKem, publicKey.subarray(0, suite.latticeKemPublic)));
  const classical = suite.classicalEncapsulate(classicalPublic);
  const kemCiphertext = Buffer.concat([lattice.ciphertext, classical.ciphertext]);
  const shared = combine(suite, lattice.sharedKey, classical.sharedSecret, classical.ciphertext, classicalPublic);
  const { key, commitment } = sealKeys(suite, type, shared, kemCiphertext, publicKey, context, sender);
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, Buffer.alloc(12), { authTagLength: 16 });
  cipher.setAAD(Buffer.concat([header(type, suite), Buffer.from(context)]));
  const body = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final(), cipher.getAuthTag()]);
  return new Uint8Array(Buffer.concat([header(type, suite), kemCiphertext, commitment, body]));
}

const LATTICE_CONTEXT = Buffer.from('pqkit/v1/sign');

function signedBytes(suite: Suite, publicKey: Uint8Array, message: string | Uint8Array, context = ''): Buffer {
  return Buffer.concat([
    Buffer.from('pqkit/v1/sign'),
    header(2, suite),
    Buffer.from([Buffer.byteLength(context)]),
    Buffer.from(context),
    digest(suite.hash, publicKey),
    digest('sha512', message),
  ]);
}

function opensslVerify(suite: Suite, signature: Uint8Array, message: string | Uint8Array, publicKeyText: string, context = ''): boolean {
  const publicKey = rawKey(publicKeyText, suite);
  const toVerify = signedBytes(suite, publicKey, message, context);
  const split = 6 + suite.curveSignature;
  const curveValid = crypto.verify(null, toVerify, publicKeyOf(suite.curve, publicKey.subarray(0, suite.curvePublic)), signature.subarray(6, split));
  const latticeValid = crypto.verify(null, toVerify, { key: publicKeyOf(suite.latticeSignature, publicKey.subarray(suite.curvePublic)), context: LATTICE_CONTEXT }, signature.subarray(split));
  return Buffer.from(signature.subarray(0, 6)).equals(header(2, suite)) && curveValid && latticeValid;
}

function opensslSign(suite: Suite, message: string | Uint8Array, secretKeyText: string, context = ''): { signature: Uint8Array; publicKey: string } {
  const seeds = rawKey(secretKeyText, suite);
  const curvePrivate = privateKeyOf(suite.curve, seeds.subarray(0, suite.curveSeed));
  const latticePrivate = privateKeyOf(suite.latticeSignature, seeds.subarray(suite.curveSeed));
  const publicKey = Buffer.concat([rawPublic(curvePrivate, suite.curvePublic), rawPublic(latticePrivate, suite.latticePublic)]);
  const toSign = signedBytes(suite, publicKey, message, context);
  const signature = Buffer.concat([header(2, suite), crypto.sign(null, toSign, curvePrivate), crypto.sign(null, toSign, { key: latticePrivate, context: LATTICE_CONTEXT })]);
  return {
    signature: new Uint8Array(signature),
    publicKey: `pqkit-v1-sig-pub:${toBase64Url(Buffer.concat([Buffer.from([suite.id]), publicKey]))}`,
  };
}

// Signed and sealed data (type 03): a signature over H(recipient key) || H(context) || message,
// placed in front of the message inside a blob whose key derivation names the sender.
const SIGNED_SEAL = 'pqkit/v1/signed-seal';

function recipientPublic(suite: Suite, secretKeyText: string): Buffer {
  const expanded: Buffer = crypto.createHash('shake256', { outputLength: suite.seedExpansion }).update(rawKey(secretKeyText, suite)).digest();
  return Buffer.concat([rawPublic(privateKeyOf(suite.latticeKem, expanded.subarray(0, 64)), suite.latticeKemPublic), suite.classicalFromSeed(expanded.subarray(64)).publicKey]);
}

function opensslOpenSigned(suite: Suite, sealed: Uint8Array, secretKeyText: string, senderPublicText: string, context = ''): Buffer {
  const inner = opensslOpen(suite, sealed, secretKeyText, context, 3, digest(suite.hash, rawKey(senderPublicText, suite)));
  const length = 6 + suite.curveSignature + (suite.id === 1 ? 3309 : 4627);
  const message = inner.subarray(length);
  const signed = Buffer.concat([digest(suite.hash, recipientPublic(suite, secretKeyText)), digest(suite.hash, context), message]);
  if (!opensslVerify(suite, inner.subarray(0, length), signed, senderPublicText, SIGNED_SEAL)) throw new Error('signature does not verify');
  return message;
}

function opensslSealSigned(suite: Suite, message: string, recipientPublicText: string, senderSecretText: string, context = ''): Uint8Array {
  const signed = Buffer.concat([digest(suite.hash, rawKey(recipientPublicText, suite)), digest(suite.hash, context), Buffer.from(message)]);
  const made = opensslSign(suite, signed, senderSecretText, SIGNED_SEAL);
  const sender = digest(suite.hash, rawKey(made.publicKey, suite));
  return opensslSeal(suite, Buffer.concat([made.signature, Buffer.from(message)]), recipientPublicText, context, 3, sender);
}

describe.skipIf(!supported).each(['standard', 'high'] as Strength[])('agrees with an independent OpenSSL implementation of SPEC.md (%s strength)', (strength) => {
  const suite = SUITES[strength];

  it('OpenSSL opens what pqkit seals', () => {
    const keys = generateEncryptionKeys({ strength });
    expect(opensslOpen(suite, seal('from pqkit', keys.publicKey), keys.secretKey).toString()).toBe('from pqkit');
    expect(opensslOpen(suite, seal('scoped', keys.publicKey, { context: 'user:7' }), keys.secretKey, 'user:7').toString()).toBe('scoped');
    expect(() => opensslOpen(suite, seal('scoped', keys.publicKey, { context: 'user:7' }), keys.secretKey, 'user:8')).toThrow();
  });

  it('pqkit opens what OpenSSL seals', () => {
    const keys = generateEncryptionKeys({ strength });
    expect(bytesToString(open(opensslSeal(suite, 'from openssl', keys.publicKey), keys.secretKey))).toBe('from openssl');
    expect(bytesToString(open(opensslSeal(suite, 'scoped', keys.publicKey, 'user:7'), keys.secretKey, { context: 'user:7' }))).toBe('scoped');
  });

  it('agrees on signed and sealed data in both directions', () => {
    const recipient = generateEncryptionKeys({ strength });
    const sender = generateSigningKeys({ strength });
    const other = generateSigningKeys({ strength });
    const fromPqkit = sealSigned('signed by pqkit', recipient.publicKey, sender.secretKey, { context: 'user:7' });
    expect(opensslOpenSigned(suite, fromPqkit, recipient.secretKey, sender.publicKey, 'user:7').toString()).toBe('signed by pqkit');
    expect(() => opensslOpenSigned(suite, fromPqkit, recipient.secretKey, other.publicKey, 'user:7')).toThrow();
    expect(() => opensslOpenSigned(suite, fromPqkit, recipient.secretKey, sender.publicKey, 'user:8')).toThrow();
    const fromOpenssl = opensslSealSigned(suite, 'signed by openssl', recipient.publicKey, sender.secretKey, 'user:7');
    expect(bytesToString(openSigned(fromOpenssl, recipient.secretKey, sender.publicKey, { context: 'user:7' }))).toBe('signed by openssl');
    expect(bytesToString(openSigned(opensslSealSigned(suite, '', recipient.publicKey, sender.secretKey), recipient.secretKey, sender.publicKey))).toBe('');
    expect(() => openSigned(fromOpenssl, recipient.secretKey, other.publicKey, { context: 'user:7' })).toThrow();
  });

  it('OpenSSL verifies what pqkit signs', () => {
    const keys = generateSigningKeys({ strength });
    expect(opensslVerify(suite, sign('release 1.2.3', keys.secretKey), 'release 1.2.3', keys.publicKey)).toBe(true);
    expect(opensslVerify(suite, sign('release 1.2.3', keys.secretKey), 'release 1.2.4', keys.publicKey)).toBe(false);
    expect(opensslVerify(suite, sign('m', keys.secretKey, { context: 'licence' }), 'm', keys.publicKey, 'licence')).toBe(true);
    expect(opensslVerify(suite, sign('m', keys.secretKey, { context: 'licence' }), 'm', keys.publicKey)).toBe(false);
  });

  it('pqkit verifies what OpenSSL signs, and derives the same public key', () => {
    const keys = generateSigningKeys({ strength });
    const made = opensslSign(suite, 'release 1.2.3', keys.secretKey);
    expect(made.publicKey).toBe(keys.publicKey);
    expect(verify(made.signature, 'release 1.2.3', keys.publicKey)).toBe(true);
    expect(verify(opensslSign(suite, 'm', keys.secretKey, 'licence').signature, 'm', keys.publicKey, { context: 'licence' })).toBe(true);
  });
});

describe('hostile inputs', () => {
  // With a public key of order 1, lenient EdDSA verification accepts (R = rB, S = r) for every message.
  const crafted = [
    { strength: 'standard' as Strength, curve: ed25519, lattice: ml_dsa65 },
    { strength: 'high' as Strength, curve: ed448, lattice: ml_dsa87 },
  ];

  for (const { strength, curve, lattice } of crafted) {
    it(`does not let a crafted classical key accept every message (${strength})`, () => {
      const suite = SUITES[strength];
      const latticeKeys = lattice.keygen();
      const identity = new Uint8Array(suite.curvePublic);
      identity[0] = 1;
      const publicKeyBytes = new Uint8Array([...identity, ...latticeKeys.publicKey]);
      const publicKey = `pqkit-v1-sig-pub:${toBase64Url(new Uint8Array([suite.id, ...publicKeyBytes]))}`;
      const r = new Uint8Array(suite.curvePublic);
      r[0] = 7;
      const curveSignature = new Uint8Array([...curve.Point.BASE.multiply(7n).toBytes(), ...r]);
      expect(curveSignature.length).toBe(suite.curveSignature);
      for (const message of ['pay 1', 'pay 1000000']) {
        const toSign = signedBytes(suite, publicKeyBytes, message);
        const signature = new Uint8Array([...header(2, suite), ...curveSignature, ...lattice.sign(toSign, latticeKeys.secretKey)]);
        expect(verify(signature, message, publicKey), message).toBe(false);
      }
    });
  }

  it('rejects a malformed encryption public key with its own error', () => {
    for (const [suite, length] of [[1, 1216], [2, 1665]]) {
      const bad = new Uint8Array(length + 1).fill(0xff);
      bad[0] = suite;
      expect(() => seal('x', `pqkit-v1-enc-pub:${toBase64Url(bad)}`), `suite ${suite}`).toThrow(PqkitError);
    }
  });

  it('rejects a high-strength public key whose curve point is not on the curve', () => {
    const keys = generateEncryptionKeys({ strength: 'high' });
    const raw = fromBase64Url(keys.publicKey.split(':')[1]).slice();
    raw.fill(0x11, 1 + 1568 + 1);
    expect(() => seal('x', `pqkit-v1-enc-pub:${toBase64Url(raw)}`)).toThrow(/not a valid key/);
  });
});
