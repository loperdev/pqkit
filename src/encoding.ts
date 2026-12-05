import { PqkitError } from './errors.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const LOOKUP = new Int8Array(128).fill(-1);
const CODES = new Uint8Array(64);
for (let i = 0; i < 64; i++) {
  LOOKUP[ALPHABET.charCodeAt(i)] = i;
  CODES[i] = ALPHABET.charCodeAt(i);
}
const { getPrototypeOf } = Object;
const { ownKeys } = Reflect;
const hasOwn = Object.prototype.hasOwnProperty;

const TypedArray = Object.getPrototypeOf(Uint8Array.prototype);
const tagOf = Object.getOwnPropertyDescriptor(TypedArray, Symbol.toStringTag)!.get!;
const byteLengthOf = Object.getOwnPropertyDescriptor(TypedArray, 'byteLength')!.get!;

// Returns a private copy of a real Uint8Array, or null for anything else. The checks read
// the engine's internal slots, so they work across realms and cannot be fooled by a Proxy,
// a faked prototype or an overridden `length`. Copying also means a caller (or another
// thread sharing the memory) cannot change the bytes while they are being processed.
// A detached or shrunk buffer cannot be copied and also gives null.
export function copyBytes(input: unknown): Uint8Array | null {
  try {
    if (tagOf.call(input) !== 'Uint8Array') return null;
    const copy = new Uint8Array(byteLengthOf.call(input));
    copy.set(input as Uint8Array);
    return copy;
  } catch {
    return null;
  }
}

// Every random byte pqkit asks for comes through here. A missing or broken generator (a
// known failure of careless polyfills) would otherwise produce identical keys without any
// error. This is a smoke test: it catches a generator that is absent, returns zeros or
// repeats itself, not one that is merely predictable.
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  const check = new Uint8Array(32);
  let healthy = false;
  try {
    const source = globalThis.crypto;
    source.getRandomValues(out);
    source.getRandomValues(check);
    let checkBits = 0;
    let outBits = 0;
    let different = 0;
    for (let i = 0; i < 32; i++) {
      checkBits |= check[i];
      different |= check[i] ^ out[i % length];
    }
    for (let i = 0; i < length; i++) outBits |= out[i];
    healthy = length >= 32 && checkBits !== 0 && outBits !== 0 && different !== 0;
  } catch {}
  if (!healthy) throw new PqkitError('no working secure random number generator (crypto.getRandomValues) is available');
  return out;
}

export function toBase64Url(input: Uint8Array): string {
  const bytes = copyBytes(input);
  if (!bytes) throw new PqkitError('expected a Uint8Array');
  const rest = bytes.length % 3;
  const out = new Uint8Array(Math.floor(bytes.length / 3) * 4 + (rest === 0 ? 0 : rest + 1));
  let i = 0;
  let o = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out[o++] = CODES[n >> 18];
    out[o++] = CODES[(n >> 12) & 63];
    out[o++] = CODES[(n >> 6) & 63];
    out[o++] = CODES[n & 63];
  }
  if (rest > 0) {
    const n = (bytes[i] << 16) | (rest === 2 ? bytes[i + 1] << 8 : 0);
    out[o++] = CODES[n >> 18];
    out[o++] = CODES[(n >> 12) & 63];
    if (rest === 2) out[o++] = CODES[(n >> 6) & 63];
  }
  bytes.fill(0);
  try {
    return new TextDecoder().decode(out);
  } catch {
    throw new PqkitError('this environment has no working TextDecoder');
  } finally {
    out.fill(0);
  }
}

// Strict: no padding, no characters outside the alphabet, no stray trailing bits,
// so every byte string has exactly one text form.
export function fromBase64Url(text: string): Uint8Array {
  if (typeof text !== 'string') throw new PqkitError('expected base64url text');
  const len = text.length;
  if (len % 4 === 1) throw new PqkitError('invalid base64url text');
  const out = new Uint8Array(Math.floor((len * 3) / 4));
  let acc = 0;
  let bits = 0;
  let pos = 0;
  for (let i = 0; i < len; i++) {
    const code = text.charCodeAt(i);
    const value = code < 128 ? LOOKUP[code] : -1;
    if (value < 0) throw new PqkitError('invalid base64url text');
    acc = (acc << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[pos++] = (acc >> bits) & 0xff;
      acc &= (1 << bits) - 1;
    }
  }
  if (acc !== 0) throw new PqkitError('invalid base64url text');
  return out;
}

const encoder = new TextEncoder();

// TextEncoder silently turns an unpaired surrogate into U+FFFD, which would make two
// different strings sign and encrypt as the same bytes.
function hasUnpairedSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0xd800 || code > 0xdfff) continue;
    const next = text.charCodeAt(i + 1);
    if (code <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) i++;
    else return true;
  }
  return false;
}

export function toBytes(input: Uint8Array | string, name: string): Uint8Array {
  if (typeof input === 'string') {
    if (hasUnpairedSurrogate(input)) throw new PqkitError(`${name} is text that cannot be encoded as UTF-8 (unpaired surrogate). Pass bytes instead.`);
    const encoded = copyBytes(encoder.encode(input));
    if (!encoded) throw new PqkitError('this environment has no working TextEncoder');
    return encoded;
  }
  const bytes = copyBytes(input);
  if (!bytes) throw new PqkitError(`${name} must be a string or Uint8Array`);
  return bytes;
}

// A misspelt or misplaced option must fail loudly: silently ignoring a context would
// remove a protection the caller believes is in place.
// Only the object's own properties are read, into an object with no prototype, so a
// value planted on Object.prototype by other code can never become an option.
export function readOptions<T extends object>(options: T | null | undefined, allowed: readonly string[]): T {
  const result: Record<string, unknown> = Object.create(null);
  if (options === null || options === undefined) return result as T;
  const entries: [string | symbol, unknown][] = [];
  try {
    if (typeof options !== 'object') throw new Error();
    // Plain means no prototype, or the Object.prototype of this or another realm.
    const proto = getPrototypeOf(options);
    if (proto !== null && (getPrototypeOf(proto) !== null || !hasOwn.call(proto, 'hasOwnProperty'))) throw new Error();
    for (const key of ownKeys(options)) entries.push([key, (options as Record<string | symbol, unknown>)[key]]);
  } catch {
    throw new PqkitError(`options must be a plain object such as { ${allowed[0]}: ... }`);
  }
  for (const [key, value] of entries) {
    let known = false;
    for (const name of allowed) known ||= name === key;
    if (!known) {
      const shown = typeof key === 'string' && key.length <= 24 ? ` "${key}"` : '';
      throw new PqkitError(`unknown option${shown}; expected "${allowed.join('" or "')}"`);
    }
    if (value === undefined) throw new PqkitError(`option "${String(key)}" is undefined; leave it out or give it a value`);
    result[key as string] = value;
  }
  return result as T;
}

export function bytesToString(input: Uint8Array): string {
  const bytes = copyBytes(input);
  if (!bytes) throw new PqkitError('expected a Uint8Array');
  let decoder;
  try {
    // A byte-order mark is kept: dropping it would make two different inputs read the same.
    decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  } catch {}
  if (decoder?.fatal !== true || decoder.ignoreBOM !== true) throw new PqkitError('this environment has no TextDecoder that can check UTF-8 strictly');
  try {
    return decoder.decode(bytes);
  } catch {
    throw new PqkitError('these bytes are not valid UTF-8 text');
  }
}
