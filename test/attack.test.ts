import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  PqkitError,
  bytesToString,
  generateEncryptionKeys,
  generateSigningKeys,
  inspect,
  SEAL_OVERHEAD,
  SIGNATURE_LENGTH,
  open,
  seal,
  sign,
  toBase64Url,
  verify,
} from '../src/index.js';
import type { Strength } from '../src/index.js';

// Each test here reproduces an attack that worked against an earlier build.

const encryption = generateEncryptionKeys();
const signing = generateSigningKeys();

describe('hostile arguments', () => {
  it('rejects strength values that name built-in object properties', () => {
    for (const strength of ['constructor', '__proto__', 'toString', 'hasOwnProperty', '', 1]) {
      expect(() => generateEncryptionKeys({ strength: strength as Strength }), String(strength)).toThrow(PqkitError);
      expect(() => generateSigningKeys({ strength: strength as Strength }), String(strength)).toThrow(PqkitError);
    }
  });

  it('treats null options as no options and rejects non-objects', () => {
    expect(bytesToString(open(seal('x', encryption.publicKey, null), encryption.secretKey, null))).toBe('x');
    expect(verify(sign('x', signing.secretKey, null), 'x', signing.publicKey, null)).toBe(true);
    expect(generateSigningKeys(null).publicKey).toMatch(/^pqkit-v1-sig-pub:/);
    expect(() => seal('x', encryption.publicKey, 'context' as never)).toThrow(PqkitError);
  });

  it('only ever throws its own error type for wrong argument types', () => {
    const junk = [undefined, null, 0, 1n, true, {}, [], [1, 2, 3], () => 1, Symbol('s'), new Date(), new ArrayBuffer(8), new Uint16Array(4), { length: 5 }];
    const sealed = seal('x', encryption.publicKey);
    const signature = sign('x', signing.secretKey);
    for (const value of junk as never[]) {
      const calls = [
        () => seal(value, encryption.publicKey),
        () => seal('x', value),
        () => seal('x', encryption.publicKey, { context: value }),
        () => open(value, encryption.secretKey),
        () => open(sealed, value),
        () => sign(value, signing.secretKey),
        () => sign('x', value),
        () => verify(value, 'x', signing.publicKey),
        () => verify(signature, value, signing.publicKey),
        () => verify(signature, 'x', value),
        () => inspect(value),
      ];
      for (const call of calls) {
        try {
          call();
        } catch (error) {
          expect(error, String(call)).toBeInstanceOf(PqkitError);
        }
      }
    }
  });

  it('accepts typed arrays from another JavaScript realm', () => {
    const foreign = vm.runInNewContext('(values) => new Uint8Array(values)');
    const sealed = foreign(Array.from(seal(foreign([104, 105]), encryption.publicKey)));
    expect(bytesToString(open(sealed, encryption.secretKey))).toBe('hi');
    const signature = foreign(Array.from(sign(foreign([104, 105]), signing.secretKey)));
    expect(verify(signature, 'hi', signing.publicKey)).toBe(true);
    expect(inspect(sealed)?.type).toBe('sealed');
  });

  it('refuses text that would silently change when encoded', () => {
    expect(() => sign('pay \uD800 100', signing.secretKey)).toThrow(/unpaired surrogate/);
    expect(() => verify(sign('pay � 100', signing.secretKey), 'pay \uD800 100', signing.publicKey)).toThrow(/unpaired surrogate/);
    expect(() => seal('x', encryption.publicKey, { context: 'a\uDC00' })).toThrow(/unpaired surrogate/);
    expect(() => seal('\uD83D', encryption.publicKey)).toThrow(/unpaired surrogate/);
    expect(bytesToString(open(seal('ok 😀', encryption.publicKey), encryption.secretKey))).toBe('ok 😀');
  });

  it('rejects misspelt, misplaced or unknown options instead of ignoring them', () => {
    const sealed = seal('token', encryption.publicKey, { context: 'user:1' });
    for (const options of [{ Context: 'user:1' }, { contxt: 'user:1' }, { context: 'user:1', extra: 1 }, 'user:1', ['user:1'], new Uint8Array([1]), 7]) {
      expect(() => open(sealed, encryption.secretKey, options as never), JSON.stringify(options)).toThrow(PqkitError);
      expect(() => seal('token', encryption.publicKey, options as never), JSON.stringify(options)).toThrow(PqkitError);
      expect(() => sign('m', signing.secretKey, options as never), JSON.stringify(options)).toThrow(PqkitError);
      expect(() => verify(sign('m', signing.secretKey), 'm', signing.publicKey, options as never), JSON.stringify(options)).toThrow(PqkitError);
    }
    expect(() => generateEncryptionKeys({ strenght: 'high' } as never)).toThrow(/unknown option/);
  });

  it('is not fooled by objects that only pretend to be byte arrays', () => {
    const pretenders = [new Proxy(new Uint8Array(4), {}), Object.create(Uint8Array.prototype), { length: 4, 0: 1, constructor: { name: 'Uint8Array' } }, new DataView(new ArrayBuffer(4))];
    for (const value of pretenders as never[]) {
      expect(() => seal(value, encryption.publicKey)).toThrow(PqkitError);
      expect(() => open(value, encryption.secretKey)).toThrow(PqkitError);
      expect(() => sign(value, signing.secretKey)).toThrow(PqkitError);
      expect(() => verify(value, 'x', signing.publicKey)).toThrow(PqkitError);
      expect(() => toBase64Url(value)).toThrow(PqkitError);
      expect(inspect(value)).toBeNull();
    }
    const spoofed = new Uint8Array([1, 2, 3, 4]);
    Object.defineProperty(spoofed, 'length', { value: 2000 });
    expect(open(seal(spoofed, encryption.publicKey), encryption.secretKey)).toEqual(new Uint8Array([1, 2, 3, 4]));
  });

  it('uses a private copy, so changing the input afterwards changes nothing', () => {
    const shared = new Uint8Array(new SharedArrayBuffer(8)).fill(7);
    const signature = sign(shared, signing.secretKey);
    shared.fill(9);
    expect(verify(signature, new Uint8Array(8).fill(7), signing.publicKey)).toBe(true);
  });

  it('reports decoding problems with its own error type', () => {
    expect(() => bytesToString(Uint8Array.of(0xff))).toThrow(PqkitError);
    expect(() => toBase64Url('abc' as never)).toThrow(PqkitError);
    expect(() => toBase64Url([300, 1, 2] as never)).toThrow(PqkitError);
  });

  it('accepts plain whitespace around a key and nothing more exotic', () => {
    const signature = sign('m', signing.secretKey);
    expect(verify(signature, 'm', `  \t${signing.publicKey}\r\n`)).toBe(true);
    for (const wrapped of [`\uFEFF${signing.publicKey}`, `${signing.publicKey}\u2028`, `\u00A0${signing.publicKey}`, `${signing.publicKey}\u0000`]) {
      expect(() => verify(signature, 'm', wrapped)).toThrow(PqkitError);
    }
  });

  it('does not name algorithms for a format version it does not know', () => {
    expect(inspect(Uint8Array.of(0x50, 0x51, 0x4b, 7, 2, 1, 0, 0))).toMatchObject({ version: 7, strength: 'unknown', algorithms: 'unknown' });
    expect(inspect(Uint8Array.of(0x50, 0x51, 0x4b, 1, 2, 9, 0, 0))).toMatchObject({ suite: 9, strength: 'unknown', algorithms: 'unknown' });
  });

  it('refuses an oversized key before decoding it', () => {
    const started = performance.now();
    expect(() => seal('x', `pqkit-v1-enc-pub:${'A'.repeat(50_000_000)}`)).toThrow(PqkitError);
    expect(() => verify(new Uint8Array(1), 'x', `pqkit-v1-sig-pub:${'A'.repeat(50_000_000)}`)).toThrow(PqkitError);
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe('other code in the same process', () => {
  const polluted = (name: string, value: unknown, body: () => void) => {
    Object.defineProperty(Object.prototype, name, { value, configurable: true, writable: true });
    try {
      body();
    } finally {
      delete (Object.prototype as Record<string, unknown>)[name];
    }
  };

  it('ignores options planted on Object.prototype', () => {
    const forAdmin = seal('x', encryption.publicKey, { context: 'admin' });
    const plain = sign('m', signing.secretKey);
    const high = generateSigningKeys({ strength: 'high' });
    for (const value of ['admin', new Uint8Array([1, 2])]) {
      polluted('context', value, () => {
        expect(() => open(forAdmin, encryption.secretKey)).toThrow(PqkitError);
        expect(() => open(forAdmin, encryption.secretKey, {})).toThrow(PqkitError);
        expect(verify(plain, 'm', signing.publicKey)).toBe(true);
        expect(verify(sign('m', signing.secretKey), 'm', signing.publicKey)).toBe(true);
        const made = sign('m', high.secretKey);
        delete (Object.prototype as Record<string, unknown>).context;
        expect(verify(made, 'm', high.publicKey)).toBe(true);
      });
    }
    polluted('strength', 'high', () => expect(generateEncryptionKeys().publicKey.length).toBe(encryption.publicKey.length));
  });

  it('refuses options that look set but are not', () => {
    const missing: { tenant?: string } = {};
    for (const options of [{ context: missing.tenant }, new Map([['context', 'a']]), new Date(), Object.create({ context: 'a' }), { get context(): string { throw new RangeError('boom'); } }]) {
      expect(() => seal('x', encryption.publicKey, options as never)).toThrow(PqkitError);
      expect(() => verify(sign('m', signing.secretKey), 'm', signing.publicKey, options as never)).toThrow(PqkitError);
    }
    const bare = Object.assign(Object.create(null), { context: 'a' });
    expect(bytesToString(open(seal('x', encryption.publicKey, bare), encryption.secretKey, { context: 'a' }))).toBe('x');
  });

  it('does not read options from a prototype, and refuses a degenerate encryption key', () => {
    const inherited = Object.create(Object.create(null, { context: { value: 'a', enumerable: true } }));
    expect(() => seal('x', encryption.publicKey, inherited)).toThrow(PqkitError);
    for (const strength of ['standard', 'high'] as const) {
      const key = generateEncryptionKeys({ strength }).publicKey;
      const raw = Buffer.from(key.split(':')[1], 'base64url');
      raw.fill(0, 1, strength === 'standard' ? 1153 : 1537);
      expect(() => seal('x', `pqkit-v1-enc-pub:${raw.toString('base64url')}`)).toThrow(/not a valid key/);
    }
    const real = crypto.getRandomValues;
    try {
      (crypto as { getRandomValues: unknown }).getRandomValues = (a: Uint8Array) => (a.length === 32 ? real.call(crypto, a) : a);
      expect(() => generateSigningKeys()).toThrow(/random/);
    } finally {
      crypto.getRandomValues = real;
    }
  });

  it('keeps a byte-order mark, and reports errors by name where Error is frozen', () => {
    const text = '\ufeffabc';
    expect(bytesToString(open(seal(text, encryption.publicKey), encryption.secretKey))).toBe(text);
    const realm = vm.createContext({});
    const FrozenError = vm.runInContext('Object.freeze(Error.prototype); Error', realm);
    const real = Object.getPrototypeOf(PqkitError.prototype);
    try {
      Object.setPrototypeOf(PqkitError.prototype, FrozenError.prototype);
      expect(new PqkitError('x').name).toBe('PqkitError');
    } finally {
      Object.setPrototypeOf(PqkitError.prototype, real);
    }
  });

  it('refuses to work with a broken random number generator', () => {
    const real = crypto.getRandomValues;
    try {
      for (const broken of [(a: Uint8Array) => a, (a: Uint8Array) => a.fill(7), () => { throw new Error('x'); }, undefined]) {
        (crypto as { getRandomValues: unknown }).getRandomValues = broken;
        expect(() => generateEncryptionKeys()).toThrow(/random/);
        expect(() => generateSigningKeys()).toThrow(/random/);
        expect(() => seal('x', encryption.publicKey)).toThrow(/random/);
        expect(() => sign('x', signing.secretKey)).toThrow(/random/);
      }
    } finally {
      crypto.getRandomValues = real;
    }
  });

  it('does not leave the secret key readable through RegExp', () => {
    const statics = RegExp as unknown as Record<string, string>;
    for (const action of [() => sign('x', signing.secretKey), () => open(seal('x', encryption.publicKey), encryption.secretKey), () => seal('x', signing.secretKey)]) {
      /(?:)/.exec('');
      try {
        action();
      } catch {}
      for (const name of ['input', '$1', '$2', 'lastMatch']) expect(statics[name]).not.toContain('-sec:');
    }
  });

  it('handles detached buffers, huge encodings and padded keys without trouble', () => {
    const detached = new Uint8Array(8);
    detached.buffer.transfer();
    expect(inspect(detached)).toBeNull();
    expect(() => seal(detached, encryption.publicKey)).toThrow(PqkitError);
    expect(() => verify(detached, 'm', signing.publicKey)).toThrow(PqkitError);
    for (const length of [0, 1, 2, 3, 4, 5, 1000, 1001]) {
      const bytes = new Uint8Array(length).map((_, i) => (i * 37 + 11) & 255);
      expect(toBase64Url(bytes)).toBe(Buffer.from(bytes).toString('base64url'));
    }
    expect(toBase64Url(new Uint8Array(48_000_000)).length).toBe(64_000_000);
    const started = performance.now();
    for (let i = 0; i < 200; i++) expect(() => verify(new Uint8Array(1), 'm', `x${' '.repeat(8190)}x`)).toThrow(PqkitError);
    expect(performance.now() - started).toBeLessThan(500);
    expect(Object.isFrozen(SEAL_OVERHEAD) && Object.isFrozen(SIGNATURE_LENGTH)).toBe(true);
  });
});

describe('signature malleability', () => {
  const raw = (text: string) => new Uint8Array(Buffer.from(text.split(':')[1], 'base64url')).subarray(1);
  const join = (...parts: (Uint8Array | number[])[]) => new Uint8Array(Buffer.concat(parts.map((part) => Buffer.from(part))));
  const little = (bytes: Uint8Array) => bytes.reduceRight((n, byte) => (n << 8n) | BigInt(byte), 0n);
  const toLittle = (value: bigint, length: number) => Uint8Array.from({ length }, (_, i) => Number((value >> BigInt(8 * i)) & 255n));
  const signedBytes = (suite: number, publicKey: Uint8Array, message: string) =>
    join(Buffer.from('pqkit/v1/sign'), [0x50, 0x51, 0x4b, 1, 2, suite], [0], suite === 1 ? sha256(publicKey) : sha512(publicKey), sha512(Buffer.from(message)));

  // A signer who knows the secret key can build these. They satisfy one form of the
  // Ed25519 equation and not the other, so tools would disagree about them.
  it('rejects a classical R that is outside the prime-order group', () => {
    const order = ed25519.Point.Fn.ORDER;
    const publicKey = raw(signing.publicKey);
    const { scalar, pointBytes } = ed25519.utils.getExtendedPublicKey(raw(signing.secretKey).subarray(0, 32));
    const honest = sign('m', signing.secretKey);
    const toSign = signedBytes(1, publicKey, 'm');
    const torsion = ed25519.Point.fromBytes(join([0xec], new Uint8Array(30).fill(0xff), [0x7f]));
    const forge = (R: Uint8Array, r: bigint) => {
      const k = little(sha512(join(R, pointBytes, toSign))) % order;
      return join(honest.subarray(0, 6), R, toLittle((r + k * scalar) % order, 32), honest.subarray(70));
    };
    expect(torsion.isSmallOrder() && !torsion.is0()).toBe(true);
    expect(verify(forge(ed25519.Point.BASE.multiply(5n).toBytes(), 5n), 'm', signing.publicKey)).toBe(true);
    expect(verify(forge(ed25519.Point.ZERO.toBytes(), 0n), 'm', signing.publicKey)).toBe(false);
    expect(verify(forge(torsion.toBytes(), 0n), 'm', signing.publicKey)).toBe(false);
    expect(verify(forge(ed25519.Point.BASE.multiply(5n).add(torsion).toBytes(), 5n), 'm', signing.publicKey)).toBe(false);
  });

  // An ML-DSA public key whose t1 is zero belongs to a secret anyone can write down, so
  // the post-quantum half could be forged by anybody.
  it('rejects an ML-DSA public key with a publicly known secret', () => {
    const suites = [
      { id: 1, curve: ed25519, lattice: ml_dsa65, seed: 32, publicKey: 1952, l: 5, k: 6, omega: 55, challenge: 48 },
      { id: 2, curve: ed448, lattice: ml_dsa87, seed: 57, publicKey: 2592, l: 7, k: 8, omega: 75, challenge: 64 },
    ];
    for (const s of suites) {
      const seed = crypto.getRandomValues(new Uint8Array(s.seed));
      const latticeKey = join(crypto.getRandomValues(new Uint8Array(32)), new Uint8Array(s.publicKey - 32));
      const publicKey = join(s.curve.getPublicKey(seed), latticeKey);
      const toSign = signedBytes(s.id, publicKey, 'anything');
      const mu = shake256(join(shake256(latticeKey, { dkLen: 64 }), [0, 0], toSign), { dkLen: 64 });
      const z = new Uint8Array(s.l * 640);
      for (let j = 0; j < s.l * 256; j++) z[(j * 20 + 19) >> 3] |= 1 << ((j * 20 + 19) & 7);
      const forged = join(shake256(join(mu, new Uint8Array(s.k * 128)), { dkLen: s.challenge }), z, new Uint8Array(s.omega + s.k));
      expect(s.lattice.verify(forged, toSign, latticeKey), `suite ${s.id}: the forgery works against the bare algorithm`).toBe(true);
      const text = `pqkit-v1-sig-pub:${Buffer.from(join([s.id], publicKey)).toString('base64url')}`;
      expect(verify(join([0x50, 0x51, 0x4b, 1, 2, s.id], s.curve.sign(toSign, seed), forged), 'anything', text)).toBe(false);
    }
  });

  const orders: [Strength, bigint, number][] = [
    ['standard', 2n ** 252n + 27742317777372353535851937790883648493n, 32],
    ['high', 2n ** 446n - 13818066809895115352007386748515426880336692474882178609894547503885n, 57],
  ];

  for (const [strength, order, size] of orders) {
    it(`rejects a second encoding of the same classical signature (${strength})`, () => {
      const keys = generateSigningKeys({ strength });
      const altered = sign('m', keys.secretKey);
      const offset = 6 + size;
      let s = 0n;
      for (let i = size - 1; i >= 0; i--) s = (s << 8n) | BigInt(altered[offset + i]);
      s += order;
      for (let i = 0; i < size; i++) {
        altered[offset + i] = Number(s & 0xffn);
        s >>= 8n;
      }
      expect(s).toBe(0n);
      expect(verify(altered, 'm', keys.publicKey)).toBe(false);
    });
  }
});

describe('fuzzing', () => {
  function mutate(source: Uint8Array, seed: number): Uint8Array {
    let state = seed;
    const next = (limit: number) => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state % limit;
    };
    let copy = source.slice();
    const kind = next(5);
    if (kind === 0) copy[next(copy.length)] ^= 1 << next(8);
    else if (kind === 1) copy = copy.subarray(0, next(copy.length));
    else if (kind === 2) copy = new Uint8Array([...copy, next(256), next(256)]);
    else if (kind === 3) copy[next(8)] = next(256);
    else copy.fill(next(2) ? 0 : 255, next(copy.length), next(copy.length));
    return copy;
  }

  for (const strength of ['standard', 'high'] as Strength[]) {
    it(`never opens or verifies a changed blob, and never throws a foreign error (${strength})`, () => {
      const enc = generateEncryptionKeys({ strength });
      const sig = generateSigningKeys({ strength });
      const sealed = seal('fuzz', enc.publicKey);
      const signature = sign('fuzz', sig.secretKey);
      for (let seed = 1; seed <= 400; seed++) {
        const badSealed = mutate(sealed, seed);
        if (Buffer.from(badSealed).equals(Buffer.from(sealed))) continue;
        expect(() => open(badSealed, enc.secretKey), `sealed seed ${seed}`).toThrow(PqkitError);
        const badSignature = mutate(signature, seed);
        if (Buffer.from(badSignature).equals(Buffer.from(signature))) continue;
        expect(verify(badSignature, 'fuzz', sig.publicKey), `signature seed ${seed}`).toBe(false);
      }
    });
  }
});

describe('command line', () => {
  const cli = new URL('../dist/cli.js', import.meta.url).pathname;
  let folder: string;
  const run = (...args: string[]) => {
    const result = spawnSync(process.execPath, [cli, ...args], { cwd: folder, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
    return { code: result.status, output: result.stdout + result.stderr };
  };
  const mode = (name: string) => (statSync(join(folder, name)).mode & 0o777).toString(8);

  beforeAll(() => {
    folder = mkdtempSync(join(tmpdir(), 'pqkit-cli-'));
    writeFileSync(join(folder, 'doc.txt'), 'hello');
    run('keygen', 'signing', '-o', 'signer');
    run('keygen', 'encryption', '-o', 'reader');
    run('sign', '-k', 'signer.key', 'doc.txt');
  });

  afterAll(() => rmSync(folder, { recursive: true, force: true }));

  it('keeps a secret key file private even when overwriting a readable one', () => {
    writeFileSync(join(folder, 'old.key'), 'old');
    writeFileSync(join(folder, 'old.pub'), 'old');
    chmodSync(join(folder, 'old.key'), 0o644);
    expect(run('keygen', 'signing', '-o', 'old', '--force').code).toBe(0);
    expect(mode('old.key')).toBe('600');
    expect(mode('signer.key')).toBe('600');
  });

  it('never reports a valid signature when something is wrong', () => {
    expect(run('verify', '-p', 'signer.pub', 'doc.txt')).toMatchObject({ code: 0 });
    for (const args of [
      ['verify', '-p', 'signer.pub', 'doc.txt', 'missing.sig'],
      ['verify', '-p', 'reader.pub', 'doc.txt'],
      ['verify', '-p', 'signer.pub', 'doc.txt', 'doc.txt'],
      ['verify', '-p', 'signer.pub', 'doc.txt', '--context', 'other'],
      ['verify', '-p', 'nothing.pub', 'doc.txt'],
      ['verify', 'doc.txt'],
    ]) {
      const result = run(...args);
      expect(result.code, args.join(' ')).not.toBe(0);
      expect(result.output, args.join(' ')).not.toMatch(/Valid/);
    }
  });

  it('reads through a symbolic link and leaves nothing behind when decryption fails', () => {
    symlinkSync('doc.txt', join(folder, 'link.txt'));
    expect(run('encrypt', '-r', 'reader.pub', 'link.txt').code).toBe(0);
    expect(run('decrypt', '-k', 'reader.key', 'link.txt.pqk', '-o', 'back.txt').code).toBe(0);
    expect(readFileSync(join(folder, 'back.txt'), 'utf8')).toBe('hello');
    expect(run('decrypt', '-k', 'reader.key', 'doc.txt.sig', '-o', 'partial.txt').code).toBe(2);
    expect(() => statSync(join(folder, 'partial.txt'))).toThrow();
  });

  it('never lets a help flag turn a failed check into success', () => {
    writeFileSync(join(folder, 'tampered.txt'), 'good');
    run('sign', '-k', 'signer.key', 'tampered.txt');
    writeFileSync(join(folder, 'tampered.txt'), 'bad');
    expect(run('verify', '-p', 'signer.pub', 'tampered.txt').code).toBe(1);
    for (const flag of ['-h', '--help']) {
      const result = run('verify', '-p', 'signer.pub', 'tampered.txt', flag);
      expect(result.code, flag).toBe(2);
      expect(result.output).not.toMatch(/Valid/);
    }
    expect(run('--help').code).toBe(0);
    expect(run('help').code).toBe(0);
  });

  it('never writes a secret key through a symbolic link', () => {
    writeFileSync(join(folder, 'precious.txt'), 'precious');
    symlinkSync('precious.txt', join(folder, 'trap.key'));
    expect(run('keygen', 'encryption', '-o', 'trap').code).toBe(2);
    expect(run('keygen', 'encryption', '-o', 'trap', '--force').code).toBe(0);
    expect(readFileSync(join(folder, 'precious.txt'), 'utf8')).toBe('precious');
    expect(mode('trap.key')).toBe('600');
  });

  it('writes decrypted files readable only by their owner', () => {
    run('encrypt', '-r', 'reader.pub', 'doc.txt', '-o', 'private.pqk');
    expect(run('decrypt', '-k', 'reader.key', 'private.pqk', '-o', 'private.txt').code).toBe(0);
    expect(mode('private.txt')).toBe('600');
  });

  it('refuses repeated, misplaced and injected options', () => {
    run('keygen', 'signing', '-o', 'other');
    writeFileSync(join(folder, 'forged.txt'), 'forged');
    run('sign', '-k', 'other.key', 'forged.txt');
    expect(run('verify', '-p', 'other.pub', 'forged.txt').code).toBe(0);
    for (const args of [
      ['verify', '-p', 'signer.pub', 'forged.txt', '-p', 'other.pub'],
      ['verify', '-p', 'signer.pub', '--public=other.pub', 'forged.txt'],
      ['verify', '-p', 'signer.pub', '--context', 'a', 'doc.txt', '--context=b'],
      ['verify', '-p', 'signer.pub', 'doc.txt', '--force'],
      ['verify', '-p', 'signer.pub', 'doc.txt', 'doc.txt.sig', 'extra'],
      ['decrypt', '-k', 'reader.key', '--out=a', 'doc.txt', '-o', 'b'],
      ['scan', 'one', 'two', '--fail-on', 'low'],
      ['scan', '.', '--fail-on', 'low', '--fail-on', 'high'],
      ['keygen', 'signing', '-o', ''],
      ['sign', '-k', '', 'doc.txt'],
      ['sign', '-k', 'signer.key', 'doc.txt', '-o', 'signer.key', '--force'],
    ]) {
      const result = run(...args);
      expect(result.code, args.join(' ')).toBe(2);
      expect(result.output, args.join(' ')).not.toMatch(/Valid|Decrypted|secret key \(/);
    }
    expect(run('verify', '-p', 'signer.pub', '--', 'doc.txt').code).toBe(0);
    expect(readFileSync(join(folder, 'signer.key'), 'utf8')).toMatch(/^pqkit-v1-sig-sec:/);
  });

  it('never shows a secret key typed in the wrong place', () => {
    const secret = readFileSync(join(folder, 'signer.key'), 'utf8').trim();
    for (const args of [['sign', secret], [secret], ['inspect', secret], ['sign', '-k', 'signer.key', 'doc.txt', '-o', `nodir/${secret}`], ['scan', secret]]) {
      const result = run(...args);
      expect(result.code).toBe(2);
      expect(result.output).not.toContain(secret.slice(20, 40));
    }
  });

  it('refuses to replace an input through another name for the same file', () => {
    run('encrypt', '-r', 'reader.pub', 'doc.txt', '-o', 'alias.pqk');
    writeFileSync(join(folder, 'k9.key'), readFileSync(join(folder, 'reader.key')));
    symlinkSync('.', join(folder, 'here'));
    symlinkSync('k9.key', join(folder, 'k9-link'));
    for (const output of ['here/k9.key', 'k9-link', 'K9.KEY']) {
      run('decrypt', '-k', 'k9.key', 'alias.pqk', '-o', output, '--force');
      expect(readFileSync(join(folder, 'k9.key'), 'utf8'), output).toMatch(/^pqkit-v1-enc-sec:/);
    }
    expect(run('sign', '-k', 'signer.key', 'doc.txt', '-o', 'e.sig', '--context', '').code).toBe(2);
  });

  it('never leaves or replaces half a key pair when a write fails', () => {
    run('keygen', 'signing', '-o', 'whole');
    const before = [readFileSync(join(folder, 'whole.key'), 'utf8'), readFileSync(join(folder, 'whole.pub'), 'utf8')];
    const limited = (...args: string[]) => spawnSync('sh', ['-c', `ulimit -f 1; exec "$0" "$@"`, process.execPath, cli, ...args], { cwd: folder, encoding: 'utf8' });
    expect(limited('keygen', 'signing', '-o', 'whole', '--force').status).toBe(2);
    expect([readFileSync(join(folder, 'whole.key'), 'utf8'), readFileSync(join(folder, 'whole.pub'), 'utf8')]).toEqual(before);
    expect(limited('keygen', 'signing', '-o', 'fresh').status).toBe(2);
    expect(readdirSync(folder).filter((name) => name.startsWith('fresh') || name.endsWith('.tmp'))).toEqual([]);
    expect(run('keygen', 'signing', '-o', 'sub/').code).toBe(2);
  });

  it('does not treat a command line without a command as success', () => {
    expect(run('--fail-on', 'high').code).toBe(2);
    expect(run('-p', 'signer.pub', '--', '', 'doc.txt').code).toBe(2);
    expect(run().code).toBe(0);
    expect(run('help').code).toBe(0);
    expect(run('verify', '-p', 'signer.pub', '--', 'doc\ufffd.txt').code).toBe(2);
  });

  it('leaves an existing key pair alone when a new one cannot be written', () => {
    run('keygen', 'signing', '-o', 'pair');
    const before = readFileSync(join(folder, 'pair.key'), 'utf8');
    rmSync(join(folder, 'pair.pub'));
    mkdirSync(join(folder, 'pair.pub'));
    expect(run('keygen', 'signing', '-o', 'pair', '--force').code).toBe(2);
    expect(readFileSync(join(folder, 'pair.key'), 'utf8')).toBe(before);
    symlinkSync('nowhere', join(folder, 'dangling.pub'));
    expect(run('keygen', 'signing', '-o', 'dangling').code).toBe(2);
    expect(readdirSync(folder).filter((name) => name.startsWith('dangling.key') || name.endsWith('.tmp'))).toEqual([]);
  });

  it('refuses inputs that are not ordinary files without hanging', () => {
    spawnSync('mkfifo', [join(folder, 'pipe')]);
    for (const input of ['pipe', '/dev/zero', '.']) {
      expect(run('sign', '-k', 'signer.key', input, '-o', 'never.sig').code, input).toBe(2);
      expect(run('sign', '-k', input, 'doc.txt', '-o', 'never.sig').code, input).toBe(2);
      expect(run('inspect', input).code, input).toBe(2);
    }
  });

  it('respects a stricter umask for ordinary output', () => {
    const result = spawnSync('sh', ['-c', `umask 077 && "${process.execPath}" "${cli}" sign -k signer.key doc.txt -o strict.sig`], { cwd: folder });
    expect(result.status).toBe(0);
    expect(mode('strict.sig')).toBe('600');
  });

  it('exits with 2 and no stack trace on any failure', () => {
    for (const args of [['verify', '-p', '.', 'doc.txt'], ['keygen', 'signing', '-o', 'missing/folder/x'], ['encrypt', '-r', 'reader.pub', '.'], ['scan', 'no-such-folder'], ['inspect', 'nope'], ['decrypt', '-k', 'reader.key', 'doc.txt', '--bogus']]) {
      const result = run(...args);
      expect(result.code, args.join(' ')).toBe(2);
      expect(result.output, args.join(' ')).not.toMatch(/\n\s+at /);
    }
  });

  it('reports an unknown format version as unknown', () => {
    writeFileSync(join(folder, 'v7'), Uint8Array.of(0x50, 0x51, 0x4b, 7, 2, 1));
    const result = run('inspect', 'v7');
    expect(result.code).toBe(1);
    expect(result.output).toMatch(/unknown/);
    expect(run('inspect', 'doc.txt.sig').code).toBe(0);
  });

  it('never prints a secret key in an error', () => {
    const secret = readFileSync(join(folder, 'reader.key'), 'utf8').trim();
    const typo = `${secret.slice(0, -1)}!`;
    for (const args of [['decrypt', '-k', secret, 'doc.txt.sig'], ['decrypt', '-k', typo, 'doc.txt.sig'], ['encrypt', '-r', typo, 'doc.txt', '-o', 'z'], ['verify', '-p', typo, 'doc.txt'], ['sign', '-k', 'reader.key', 'doc.txt', '-o', 'x.sig'], ['decrypt', '-k', 'signer.key', 'link.txt.pqk', '-o', 'y']]) {
      const result = run(...args);
      expect(result.code).toBe(2);
      expect(result.output).not.toContain(secret.slice(20, 44));
    }
  });

  it('cannot be made to show a fake clean scan by a hostile repository', () => {
    writeFileSync(join(folder, 'evil.js'), "createECDH('secp256k1') \x1b[2K\x1b[1A\x1b[2K\rNothing found. ‮ /* kyber */\n");
    writeFileSync(join(folder, 'na\x1b[31mme\nHIGH fake.js'), "jwt.sign(p, k, { algorithm: 'RS256' })\n");
    const result = run('scan', '.', '--fail-on', 'high');
    expect(result.code).toBe(1);
    expect(/[\x1b‮]/.test(result.output)).toBe(false);
    expect(result.output).not.toMatch(/\nHIGH fake/);
    expect(result.output).toMatch(/evil\.js:1/);
    expect(() => JSON.parse(run('scan', '.', '--json').output)).not.toThrow();
  });
});
