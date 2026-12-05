import { concatBytes } from '@noble/hashes/utils.js';
import { fromBase64Url, toBase64Url } from './encoding.js';
import { PqkitError } from './errors.js';

const KINDS = {
  'enc-pub': 'an encryption public key',
  'enc-sec': 'an encryption secret key',
  'sig-pub': 'a signing public key',
  'sig-sec': 'a signing secret key',
} as const;

export type KeyKind = keyof typeof KINDS;

// Longest real key is under 4,000 characters; refuse anything far beyond that before decoding it.
const MAX_KEY_TEXT = 8192;
const hasOwn = Object.prototype.hasOwnProperty;

const PREFIX = 'pqkit-v1-';
const KIND_LENGTH = 7;

// Keys are often read from files and environment variables, so plain spaces, tabs and
// line breaks around them are allowed. Nothing else is.
const isPadding = (code: number) => code === 0x20 || code === 0x09 || code === 0x0d || code === 0x0a;

function strip(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isPadding(text.charCodeAt(start))) start++;
  while (end > start && isPadding(text.charCodeAt(end - 1))) end--;
  return text.slice(start, end);
}

// Keys are taken apart by hand. A regular expression would leave the last key it saw
// readable through RegExp.input, for any code in the process and in any memory dump.
function split(text: unknown): { kind: KeyKind; body: string } | null {
  if (typeof text !== 'string' || text.length > MAX_KEY_TEXT) return null;
  const key = strip(text);
  const colon = PREFIX.length + KIND_LENGTH;
  if (!key.startsWith(PREFIX) || key.charCodeAt(colon) !== 0x3a || key.length === colon + 1) return null;
  const kind = key.slice(PREFIX.length, colon);
  if (!hasOwn.call(KINDS, kind)) return null;
  for (let i = colon + 1; i < key.length; i++) {
    const code = key.charCodeAt(i);
    const valid = (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code === 0x2d || code === 0x5f;
    if (!valid) return null;
  }
  return { kind: kind as KeyKind, body: key.slice(colon + 1) };
}

export function encodeKey(kind: KeyKind, suite: number, bytes: Uint8Array): string {
  const raw = concatBytes(Uint8Array.of(suite), bytes);
  const text = `pqkit-v1-${kind}:${toBase64Url(raw)}`;
  raw.fill(0);
  return text;
}

// Error messages name the kind of key involved but never include key text.
export function decodeKey(text: string, kind: KeyKind, lengthBySuite: Record<number, number>): { suite: number; bytes: Uint8Array } {
  const parts = split(text);
  if (!parts) throw new PqkitError(`expected ${KINDS[kind]} (a string starting with "pqkit-v1-${kind}:")`);
  const found = parts.kind;
  if (found !== kind) throw new PqkitError(`expected ${KINDS[kind]}, got ${KINDS[found]}`);
  let raw: Uint8Array;
  try {
    raw = fromBase64Url(parts.body);
  } catch {
    throw new PqkitError(`${KINDS[kind]} was given, but it is damaged (cut off or mistyped)`);
  }
  const length = raw.length > 0 && hasOwn.call(lengthBySuite, raw[0]) ? lengthBySuite[raw[0]] : undefined;
  if (length === undefined) {
    throw new PqkitError(`${KINDS[kind]} was given, but it uses an algorithm suite this copy of pqkit does not understand. Upgrade pqkit.`);
  }
  if (raw.length !== length + 1) throw new PqkitError(`${KINDS[kind]} was given, but it is damaged (wrong length)`);
  return { suite: raw[0], bytes: raw.subarray(1) };
}

export function keyKind(text: string): KeyKind | null {
  return split(text)?.kind ?? null;
}
