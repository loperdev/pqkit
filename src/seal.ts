import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import type { CHash } from '@noble/hashes/utils.js';
import { ml_kem1024_p384, ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { copyBytes, randomBytes, readOptions, toBytes } from './encoding.js';
import { PqkitError } from './errors.js';
import { HEADER_LENGTH, TYPE_SEALED, TYPE_SIGNED_SEALED, makeHeader, requireHeader, strengthOf, suiteFor } from './format.js';
import type { KeyOptions, Strength } from './format.js';
import { decodeKey, encodeKey } from './keys.js';

interface SealSuite {
  kem: typeof ml_kem768_x25519;
  latticeVector: number;
  hash: CHash;
  seed: number;
  encapsulationRandom: number;
  publicKey: number;
  secretKey: number;
  ciphertext: number;
}

const SUITES: Record<number, SealSuite> = {
  1: { kem: ml_kem768_x25519, latticeVector: 1152, hash: sha256, seed: 32, encapsulationRandom: 64, publicKey: 1216, secretKey: 32, ciphertext: 1120 },
  2: { kem: ml_kem1024_p384, latticeVector: 1536, hash: sha512, seed: 32, encapsulationRandom: 80, publicKey: 1665, secretKey: 32, ciphertext: 1665 },
};

const PUBLIC_KEY_LENGTHS = { 1: SUITES[1].publicKey, 2: SUITES[2].publicKey };
const SECRET_KEY_LENGTHS = { 1: SUITES[1].secretKey, 2: SUITES[2].secretKey };
const TAG_LENGTH = 16;
const KEY_LENGTH = 32;
const COMMITMENT_LENGTH = 32;
const LABEL = new TextEncoder().encode('pqkit/v1/seal');

// Each message gets a fresh key from the key exchange, so a fixed nonce is never reused.
const NONCE = new Uint8Array(12);
const NO_SENDER = new Uint8Array(0);

export const SEAL_OVERHEAD: Readonly<Record<Strength, number>> = Object.freeze({
  standard: HEADER_LENGTH + SUITES[1].ciphertext + COMMITMENT_LENGTH + TAG_LENGTH,
  high: HEADER_LENGTH + SUITES[2].ciphertext + COMMITMENT_LENGTH + TAG_LENGTH,
});

export interface KeyPair {
  publicKey: string;
  secretKey: string;
}

export interface ContextOptions {
  context?: Uint8Array | string;
}

export function generateEncryptionKeys(options?: KeyOptions | null): KeyPair {
  const suite = suiteFor(options);
  const seed = randomBytes(SUITES[suite].seed);
  let keys;
  try {
    keys = SUITES[suite].kem.keygen(seed);
  } catch {
    throw new PqkitError('key generation failed; try again');
  }
  const { publicKey, secretKey } = keys;
  const pair = { publicKey: encodeKey('enc-pub', suite, publicKey), secretKey: encodeKey('enc-sec', suite, secretKey) };
  seed.fill(0);
  secretKey.fill(0);
  return pair;
}

// The second half of the output is stored in the blob. ChaCha20-Poly1305 alone lets
// someone who holds two keys build one blob that opens to a different plaintext under
// each; the commitment ties a blob to one key, one recipient and one context.
function deriveKeys(suite: SealSuite, sharedSecret: Uint8Array, header: Uint8Array, kemCiphertext: Uint8Array, publicKey: Uint8Array, context: Uint8Array, sender: Uint8Array) {
  const info = concatBytes(LABEL, header, suite.hash(kemCiphertext), suite.hash(publicKey), suite.hash(context), sender);
  const output = hkdf(suite.hash, sharedSecret, undefined, info, KEY_LENGTH + COMMITMENT_LENGTH);
  return { output, key: output.subarray(0, KEY_LENGTH), commitment: output.subarray(KEY_LENGTH) };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  let difference = a.length ^ b.length;
  for (let i = 0; i < a.length && i < b.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}

function readContext(options: ContextOptions | null | undefined): Uint8Array {
  const context = readOptions(options, ['context']).context;
  return context === undefined ? new Uint8Array(0) : toBytes(context, 'context');
}

export function seal(data: Uint8Array | string, recipientPublicKey: string, options?: ContextOptions | null): Uint8Array {
  const plaintext = toBytes(data, 'data');
  const { suite, bytes } = decodeKey(recipientPublicKey, 'enc-pub', PUBLIC_KEY_LENGTHS);
  return sealWith(TYPE_SEALED, plaintext, suite, bytes, readContext(options), NO_SENDER);
}

export const suiteHash = (suite: number): CHash => SUITES[suite].hash;
export const decodeRecipient = (recipientPublicKey: string) => decodeKey(recipientPublicKey, 'enc-pub', PUBLIC_KEY_LENGTHS);
export { readContext };

// `plaintext` is wiped. `sender` is empty for ordinary sealed data and the hash of the
// sender's signing public key for signed and sealed data.
export function sealWith(type: number, plaintext: Uint8Array, suiteId: number, publicKey: Uint8Array, context: Uint8Array, sender: Uint8Array): Uint8Array {
  const suite = SUITES[suiteId];
  const header = makeHeader(type, suiteId);
  // With an all-zero ML-KEM vector the post-quantum half would protect nothing.
  let vector = 0;
  for (let i = 0; i < suite.latticeVector; i++) vector |= publicKey[i];
  if (vector === 0) throw new PqkitError('an encryption public key was given, but it is not a valid key');
  const random = randomBytes(suite.encapsulationRandom);
  let encapsulated;
  try {
    encapsulated = suite.kem.encapsulate(publicKey, random);
  } catch {
    throw new PqkitError('an encryption public key was given, but it is not a valid key');
  }
  const { cipherText, sharedSecret } = encapsulated;
  const { output, key, commitment } = deriveKeys(suite, sharedSecret, header, cipherText, publicKey, context, sender);
  const body = chacha20poly1305(key, NONCE, concatBytes(header, context)).encrypt(plaintext);
  const sealed = concatBytes(header, cipherText, commitment, body);
  output.fill(0);
  sharedSecret.fill(0);
  random.fill(0);
  plaintext.fill(0);
  return sealed;
}

export function open(input: Uint8Array, secretKey: string, options?: ContextOptions | null): Uint8Array {
  return openWith(TYPE_SEALED, input, secretKey, readContext(options), () => NO_SENDER, 0).plaintext;
}

export const OPEN_FAILED = 'could not open: wrong key, wrong context, or the data was changed';
export const OPEN_SIGNED_FAILED = 'could not open: wrong key, wrong sender, wrong context, or the data was changed';

// Returns the plaintext and the recipient's public key (derived from the secret key).
// `senderFor` is given the suite of the blob and returns the sender binding for it.
export function openWith(
  type: number,
  input: Uint8Array,
  secretKey: string,
  context: Uint8Array,
  senderFor: (suite: number) => Uint8Array,
  minimumPlaintext: number | ((suite: number) => number),
): { plaintext: Uint8Array; publicKey: Uint8Array; suite: number } {
  const what = type === TYPE_SIGNED_SEALED ? 'signed and sealed data' : 'sealed data';
  const failed = type === TYPE_SIGNED_SEALED ? OPEN_SIGNED_FAILED : OPEN_FAILED;
  const sealed = copyBytes(input);
  if (!sealed) throw new PqkitError(`${what} must be a Uint8Array`);
  const { suite: suiteId, bytes: secret } = decodeKey(secretKey, 'enc-sec', SECRET_KEY_LENGTHS);
  const suite = SUITES[suiteId];
  const sealedSuite = requireHeader(sealed, type, what);
  if (sealedSuite !== suiteId) {
    throw new PqkitError(`this data was sealed for a ${strengthOf(sealedSuite)}-strength key, but a ${strengthOf(suiteId)}-strength key was given`);
  }
  const sender = senderFor(suiteId);
  const minimum = typeof minimumPlaintext === 'function' ? minimumPlaintext(suiteId) : minimumPlaintext;
  if (sealed.length < HEADER_LENGTH + suite.ciphertext + COMMITMENT_LENGTH + minimum + TAG_LENGTH) throw new PqkitError(`${what} is cut short`);
  const header = sealed.subarray(0, HEADER_LENGTH);
  const kemCiphertext = sealed.subarray(HEADER_LENGTH, HEADER_LENGTH + suite.ciphertext);
  const commitment = sealed.subarray(HEADER_LENGTH + suite.ciphertext, HEADER_LENGTH + suite.ciphertext + COMMITMENT_LENGTH);
  const body = sealed.subarray(HEADER_LENGTH + suite.ciphertext + COMMITMENT_LENGTH);
  // The curve code uses the generator internally; a broken one is reported as such
  // and not as a wrong key.
  randomBytes(32);
  let sharedSecret: Uint8Array | undefined;
  let derived: ReturnType<typeof deriveKeys> | undefined;
  try {
    sharedSecret = suite.kem.decapsulate(kemCiphertext, secret);
    const publicKey = suite.kem.getPublicKey(secret);
    derived = deriveKeys(suite, sharedSecret, header, kemCiphertext, publicKey, context, sender);
    const committed = sameBytes(derived.commitment, commitment);
    const plaintext = chacha20poly1305(derived.key, NONCE, concatBytes(header, context)).decrypt(body);
    if (!committed) {
      plaintext.fill(0);
      throw new PqkitError('commitment');
    }
    return { plaintext, publicKey, suite: suiteId };
  } catch {
    throw new PqkitError(failed);
  } finally {
    derived?.output.fill(0);
    sharedSecret?.fill(0);
    secret.fill(0);
  }
}
