import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import type { CHash } from '@noble/hashes/utils.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { copyBytes, randomBytes, readOptions, toBytes } from './encoding.js';
import { PqkitError } from './errors.js';
import { HEADER_LENGTH, TYPE_SIGNATURE, makeHeader, requireHeader, suiteFor } from './format.js';
import type { KeyOptions, Strength } from './format.js';
import { decodeKey, encodeKey } from './keys.js';
import type { ContextOptions, KeyPair } from './seal.js';

interface SignSuite {
  curve: typeof ed25519;
  lattice: typeof ml_dsa65;
  keyHash: CHash;
  curveSeed: number;
  curvePublic: number;
  curveSignature: number;
  latticePublic: number;
  latticeSignature: number;
}

const LATTICE_SEED = 32;

const SUITES: Record<number, SignSuite> = {
  1: { curve: ed25519, lattice: ml_dsa65, keyHash: sha256, curveSeed: 32, curvePublic: 32, curveSignature: 64, latticePublic: 1952, latticeSignature: 3309 },
  2: { curve: ed448, lattice: ml_dsa87, keyHash: sha512, curveSeed: 57, curvePublic: 57, curveSignature: 114, latticePublic: 2592, latticeSignature: 4627 },
};

const publicLength = (suite: SignSuite) => suite.curvePublic + suite.latticePublic;
const secretLength = (suite: SignSuite) => suite.curveSeed + LATTICE_SEED;
const signatureLength = (suite: SignSuite) => HEADER_LENGTH + suite.curveSignature + suite.latticeSignature;

const PUBLIC_KEY_LENGTHS = { 1: publicLength(SUITES[1]), 2: publicLength(SUITES[2]) };
const SECRET_KEY_LENGTHS = { 1: secretLength(SUITES[1]), 2: secretLength(SUITES[2]) };
const LABEL = new TextEncoder().encode('pqkit/v1/sign');

export const SIGNATURE_LENGTH: Readonly<Record<Strength, number>> = Object.freeze({
  standard: signatureLength(SUITES[1]),
  high: signatureLength(SUITES[2]),
});

// The underlying libraries read `context` from their options object. Giving them the
// property explicitly means a value planted on Object.prototype is never picked up.
const NO_CONTEXT = { context: undefined };
const STRICT = { context: undefined, zip215: false };
// ML-DSA gets the label as its own context string, so the lattice half does not verify
// as an ordinary ML-DSA signature (which has an empty context) on any message.
const LATTICE = { context: LABEL };

function publicFromSeeds(suite: SignSuite, seeds: Uint8Array) {
  const lattice = suite.lattice.keygen(seeds.subarray(suite.curveSeed));
  const publicKey = concatBytes(suite.curve.getPublicKey(seeds.subarray(0, suite.curveSeed)), lattice.publicKey);
  return { publicKey, latticeSecret: lattice.secretKey };
}

export function generateSigningKeys(options?: KeyOptions | null): KeyPair {
  const suiteId = suiteFor(options);
  const suite = SUITES[suiteId];
  const seeds = randomBytes(secretLength(suite));
  const { publicKey, latticeSecret } = publicFromSeeds(suite, seeds);
  latticeSecret.fill(0);
  const pair = { publicKey: encodeKey('sig-pub', suiteId, publicKey), secretKey: encodeKey('sig-sec', suiteId, seeds) };
  seeds.fill(0);
  return pair;
}

// Both algorithms sign this, not the raw message, so neither half can be lifted out
// and passed off as a standalone classical or ML-DSA signature on the same message.
function signedBytes(suite: SignSuite, header: Uint8Array, context: Uint8Array, publicKey: Uint8Array, message: Uint8Array): Uint8Array {
  return concatBytes(LABEL, header, Uint8Array.of(context.length), context, suite.keyHash(publicKey), sha512(message));
}

function readContext(options: ContextOptions | null | undefined): Uint8Array {
  const given = readOptions(options, ['context']).context;
  const context = given === undefined ? new Uint8Array(0) : toBytes(given, 'context');
  if (context.length > 255) throw new PqkitError('signing context must be 255 bytes or fewer');
  return context;
}

// The raw public key that belongs to a signing secret key.
export function signerPublicKey(secretKey: string): { suite: number; publicKey: Uint8Array } {
  const { suite, bytes: seeds } = decodeKey(secretKey, 'sig-sec', SECRET_KEY_LENGTHS);
  const { publicKey, latticeSecret } = publicFromSeeds(SUITES[suite], seeds);
  latticeSecret.fill(0);
  seeds.fill(0);
  return { suite, publicKey };
}

export const decodeSigner = (publicKey: string) => decodeKey(publicKey, 'sig-pub', PUBLIC_KEY_LENGTHS);
export const signatureLengthOf = (suite: number): number => signatureLength(SUITES[suite]);

export function sign(data: Uint8Array | string, secretKey: string, options?: ContextOptions | null): Uint8Array {
  const message = toBytes(data, 'data');
  const { suite: suiteId, bytes: seeds } = decodeKey(secretKey, 'sig-sec', SECRET_KEY_LENGTHS);
  const suite = SUITES[suiteId];
  const context = readContext(options);
  // Drawn first: the curve code also uses the generator internally, and a broken one
  // must be reported as such before anything is computed.
  const extraEntropy = randomBytes(32);
  const { publicKey, latticeSecret } = publicFromSeeds(suite, seeds);
  const header = makeHeader(TYPE_SIGNATURE, suiteId);
  const toSign = signedBytes(suite, header, context, publicKey, message);
  const signature = concatBytes(
    header,
    suite.curve.sign(toSign, seeds.subarray(0, suite.curveSeed), NO_CONTEXT),
    suite.lattice.sign(toSign, latticeSecret, { context: LABEL, extraEntropy }),
  );
  latticeSecret.fill(0);
  seeds.fill(0);
  extraEntropy.fill(0);
  message.fill(0);
  return signature;
}

export function verify(input: Uint8Array, data: Uint8Array | string, publicKey: string, options?: ContextOptions | null): boolean {
  const message = toBytes(data, 'data');
  const { suite: suiteId, bytes: key } = decodeKey(publicKey, 'sig-pub', PUBLIC_KEY_LENGTHS);
  const suite = SUITES[suiteId];
  const context = readContext(options);
  const signature = copyBytes(input);
  if (!signature) throw new PqkitError('signature must be a Uint8Array');
  if (signature.length !== signatureLength(suite)) return false;
  try {
    if (requireHeader(signature, TYPE_SIGNATURE, 'signature') !== suiteId) return false;
  } catch {
    return false;
  }
  const header = signature.subarray(0, HEADER_LENGTH);
  const curveSignature = signature.subarray(HEADER_LENGTH, HEADER_LENGTH + suite.curveSignature);
  const latticeSignature = signature.subarray(HEADER_LENGTH + suite.curveSignature);
  const toVerify = signedBytes(suite, header, context, key, message);
  message.fill(0);
  const curveKey = key.subarray(0, suite.curvePublic);
  const latticeKey = key.subarray(suite.curvePublic);
  // Strict RFC 8032 rules: the Ed25519 default (ZIP-215) accepts small-order public keys,
  // which lets a crafted key pass the classical half for every message. The public key and
  // R must also lie in the prime-order group, so every verifier reaches the same answer
  // whichever form of the verification equation it uses.
  let curveValid = false;
  let latticeValid = false;
  try {
    const R = suite.curve.Point.fromBytes(curveSignature.subarray(0, suite.curvePublic), false);
    const inGroup = suite.curve.Point.fromBytes(curveKey, false).isTorsionFree() && R.isTorsionFree() && !R.isSmallOrder();
    curveValid = inGroup && suite.curve.verify(curveSignature, toVerify, curveKey, STRICT);
  } catch {}
  try {
    // An ML-DSA key whose t1 is all zero has a secret anyone can write down.
    let t1 = 0;
    for (let i = 32; i < latticeKey.length; i++) t1 |= latticeKey[i];
    latticeValid = t1 !== 0 && suite.lattice.verify(latticeSignature, toVerify, latticeKey, LATTICE);
  } catch {}
  return curveValid && latticeValid;
}
