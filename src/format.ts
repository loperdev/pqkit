import { copyBytes, readOptions } from './encoding.js';
import { PqkitError } from './errors.js';

export const VERSION = 1;
export const TYPE_SEALED = 1;
export const TYPE_SIGNATURE = 2;
export const TYPE_SIGNED_SEALED = 3;
export const HEADER_LENGTH = 6;

export type Strength = 'standard' | 'high';


const MAGIC = [0x50, 0x51, 0x4b];

export type BlobType = 'sealed' | 'signature' | 'signed-sealed';

const TYPE_NAMES: Record<number, BlobType> = {
  [TYPE_SEALED]: 'sealed',
  [TYPE_SIGNATURE]: 'signature',
  [TYPE_SIGNED_SEALED]: 'signed-sealed',
};

const TYPE_WORDS: Record<BlobType, string> = {
  sealed: 'sealed message',
  signature: 'signature',
  'signed-sealed': 'signed and sealed message',
};

const SUITE_NAMES: Record<string, string> = {
  'sealed:1': 'X-Wing (ML-KEM-768 + X25519), HKDF-SHA-256, ChaCha20-Poly1305',
  'sealed:2': 'MLKEM1024-P384 (ML-KEM-1024 + P-384), HKDF-SHA-512, ChaCha20-Poly1305',
  'signature:1': 'Ed25519 + ML-DSA-65',
  'signature:2': 'Ed448 + ML-DSA-87',
  'signed-sealed:1': 'X-Wing (ML-KEM-768 + X25519), HKDF-SHA-256, ChaCha20-Poly1305; signed inside with Ed25519 + ML-DSA-65',
  'signed-sealed:2': 'MLKEM1024-P384 (ML-KEM-1024 + P-384), HKDF-SHA-512, ChaCha20-Poly1305; signed inside with Ed448 + ML-DSA-87',
};

export interface BlobInfo {
  version: number;
  type: BlobType;
  suite: number;
  strength: Strength | 'unknown';
  algorithms: string;
}

export interface KeyOptions {
  strength?: Strength;
}

export function suiteFor(options: KeyOptions | null | undefined): number {
  const strength = readOptions(options, ['strength']).strength ?? 'standard';
  if (strength === 'standard') return 1;
  if (strength === 'high') return 2;
  throw new PqkitError('strength must be "standard" or "high"');
}

export function strengthOf(suite: number): Strength | 'unknown' {
  return suite === 1 ? 'standard' : suite === 2 ? 'high' : 'unknown';
}

export function makeHeader(type: number, suite: number): Uint8Array {
  return Uint8Array.of(...MAGIC, VERSION, type, suite);
}

export function inspect(input: Uint8Array): BlobInfo | null {
  const blob = copyBytes(input);
  return blob ? describe(blob) : null;
}

function describe(blob: Uint8Array): BlobInfo | null {
  if (blob.length < HEADER_LENGTH) return null;
  if (blob[0] !== MAGIC[0] || blob[1] !== MAGIC[1] || blob[2] !== MAGIC[2]) return null;
  if (!Object.prototype.hasOwnProperty.call(TYPE_NAMES, blob[4])) return null;
  const type = TYPE_NAMES[blob[4]];
  const name = `${type}:${blob[5]}`;
  const known = blob[3] === VERSION && Object.prototype.hasOwnProperty.call(SUITE_NAMES, name);
  return { version: blob[3], type, suite: blob[5], strength: known ? strengthOf(blob[5]) : 'unknown', algorithms: known ? SUITE_NAMES[name] : 'unknown' };
}

export function requireHeader(blob: Uint8Array, type: number, what: string): number {
  const info = describe(blob);
  if (!info) throw new PqkitError(`this is not pqkit ${what}`);
  if (info.type !== TYPE_NAMES[type]) {
    throw new PqkitError(`expected pqkit ${what}, got a pqkit ${TYPE_WORDS[info.type]}`);
  }
  if (info.strength === 'unknown') {
    throw new PqkitError(
      `this ${what} uses format version ${info.version}, suite ${info.suite}, which this copy of pqkit does not understand. Upgrade pqkit.`,
    );
  }
  return info.suite;
}
