#!/usr/bin/env node
import { randomBytes, randomUUID } from 'node:crypto';
import { closeSync, constants, copyFileSync, existsSync, fchmodSync, fstatSync, linkSync, lstatSync, openSync, readFileSync, readSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  PqkitError,
  SIGNED_SEAL_OVERHEAD,
  generateEncryptionKeys,
  generateSigningKeys,
  inspect,
  open,
  openSigned,
  seal,
  sealSigned,
  sign,
  verify,
} from './index.js';
import { toCbom } from './cbom.js';
import { toSarif } from './sarif.js';
import { KINDS, printable, redact, scan } from './scan.js';
import type { Finding, Kind, Severity } from './scan.js';

const MAX_FILE_BYTES = 256 * 1024 * 1024;
const MAX_KEY_FILE_BYTES = 16 * 1024;
const GROUP_LIMIT = 30;
const NAMED_LIMIT = 8;
const PRIVATE = 0o600;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: string) => (text: string) => (color ? `\x1b[${code}m${text}\x1b[0m` : text);
const bold = paint('1');
const dim = paint('2');
const red = paint('31');
const yellow = paint('33');
const green = paint('32');
const cyan = paint('36');

const HELP = `${bold('pqkit')}  quantum-safe encryption, signatures and a migration scanner

${bold('Keys')}
  pqkit keygen encryption [-o name]     make a key pair for encrypting
  pqkit keygen signing [-o name]        make a key pair for signing
                                        with -o, writes name.pub and name.key
      --high                            top strength level (ML-KEM-1024, ML-DSA-87);
                                        larger keys and signatures

${bold('Files')}
  pqkit encrypt -r <public key> <file>  writes <file>.pqk
      --sign-key <key file>             also sign it, so the reader knows it is from you
  pqkit decrypt -k <key file> <file>    restores the original file
      --from <public key>               required for a signed file: the sender's public key
  pqkit sign -k <key file> <file>       writes <file>.sig
  pqkit verify -p <public key> <file>   checks <file>.sig
  pqkit inspect <file>                  shows which algorithms made a file

${bold('Migration')}
  pqkit scan [folder]                   find the old algorithms in a codebase
      --json                            machine-readable output
      --sarif                           SARIF 2.1.0, for GitHub code scanning
      --cbom                            CycloneDX 1.6 cryptography bill of materials
      --all                             list every finding
      --no-tests                        leave test, fixture and example files unread
      --fail-on <high|medium|low>       exit 1 at this severity or above (for CI)

${bold('Options')}
  -o, --out <path>     where to write the result
  --context <text>     bind the result to a purpose; must match to open or verify
  --force              replace an existing output file

A public key can be given as text or as a file. A secret key is read from a
file (-k) or from the PQKIT_SECRET_KEY environment variable, never typed on
the command line.

In scripts, put -- before file names that come from somewhere else, so a name
that starts with a dash cannot be read as an option:
  pqkit verify -p signer.pub -- "$FILE"

Exit codes: 0 success, 1 invalid signature or scan findings, 2 any error.`;

class UsageError extends Error {}

// Anything typed on the command line may be a secret key in the wrong place, so it is
// cleaned before it is shown.
const shown = (text: string) => printable(redact(text));

const errorCode = (error: unknown) => (error as NodeJS.ErrnoException)?.code;

// The file is opened once and everything is decided from that one handle, so it cannot be
// swapped for something else (a device, a larger file) between the check and the read.
function readLimited(path: string, limit: number, tooLarge: string): Uint8Array {
  let file: number;
  try {
    file = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') throw new UsageError(`No such file: ${shown(path)}`);
    throw new UsageError(`Cannot read ${shown(path)} (${errorCode(error) ?? 'error'})`);
  }
  try {
    const stats = fstatSync(file);
    if (!stats.isFile()) throw new UsageError(`Not a file: ${shown(path)}`);
    if (stats.size > limit) throw new UsageError(tooLarge);
    const data = new Uint8Array(stats.size);
    let filled = 0;
    while (filled < data.length) {
      const count = readSync(file, data, filled, data.length - filled, filled);
      if (count === 0) throw new UsageError(`${shown(path)} changed while it was being read.`);
      filled += count;
    }
    return data;
  } finally {
    closeSync(file);
  }
}

function readInput(path: string, extra = 0): Uint8Array {
  return readLimited(path, MAX_FILE_BYTES + extra, `${shown(path)} is larger than 256 MB, which this version cannot handle in one piece.`);
}

function isFolder(path: string): boolean {
  try {
    return lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

function present(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

function checkTarget(path: string, force: boolean): void {
  if (isFolder(path)) throw new UsageError(`${shown(path)} is a folder.`);
  if (!force && present(path)) throw new UsageError(`${shown(path)} already exists. Use --force to replace it.`);
}

// A temporary file can hold a secret key or decrypted data, so it is also removed when
// the process is told to stop. A process that is killed outright can still leave one.
const temporaries = new Set<string>();

function removeTemporary(path: string): void {
  try {
    unlinkSync(path);
  } catch {}
  temporaries.delete(path);
}

for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
  process.on(signal, () => {
    for (const path of [...temporaries]) removeTemporary(path);
    process.exit(2);
  });
}

// The result is written to a temporary file beside the target and then moved into place.
// An interrupted run leaves no half-written file, a symbolic link at the target is
// replaced and never written through, and a secret never inherits looser permissions.
function writeTemporary(path: string, data: Uint8Array | string, secret: boolean): string {
  const temporary = `${path}.${randomBytes(6).toString('hex')}.tmp`;
  temporaries.add(temporary);
  try {
    const file = openSync(temporary, 'wx', secret ? PRIVATE : 0o666);
    try {
      if (secret) fchmodSync(file, PRIVATE);
      writeFileSync(file, data);
    } finally {
      closeSync(file);
    }
  } catch (error) {
    removeTemporary(temporary);
    throw new UsageError(`Cannot write ${shown(path)} (${errorCode(error) ?? 'error'})`);
  }
  return temporary;
}

// Without --force the target is created only if nothing is there, in one step, so a file
// that appears at the last moment is never replaced.
function moveIntoPlace(temporary: string, path: string, force: boolean): void {
  try {
    if (force) {
      renameSync(temporary, path);
      return;
    }
    try {
      linkSync(temporary, path);
    } catch (error) {
      if (errorCode(error) === 'EEXIST') throw error;
      // File systems without hard links.
      copyFileSync(temporary, path, constants.COPYFILE_EXCL);
    }
  } catch (error) {
    if (errorCode(error) === 'EEXIST') throw new UsageError(`${shown(path)} already exists. Use --force to replace it.`);
    throw new UsageError(`Cannot write ${shown(path)} (${errorCode(error) ?? 'error'})`);
  } finally {
    removeTemporary(temporary);
  }
}

function writeOutput(path: string, data: Uint8Array | string, force: boolean, secret = false): void {
  checkTarget(path, force);
  moveIntoPlace(writeTemporary(path, data, secret), path, force);
}

const sameFile = (a: string, b: string) => {
  if (resolve(a) === resolve(b)) return true;
  try {
    const one = statSync(a);
    const two = statSync(b);
    return one.dev === two.dev && one.ino === two.ino;
  } catch {
    return false;
  }
};

function refuseOverwrite(output: string, ...inputs: (string | undefined)[]): void {
  for (const input of inputs) {
    if (input !== undefined && sameFile(input, output)) throw new UsageError(`The output ${shown(output)} would replace one of the input files. Choose another name with -o.`);
  }
}

const KEY_TEXT = /^\s*pqkit-v1-[a-z-]+:/;

// What was typed after -r, -p or -k is never echoed back: it may be a mistyped secret key.
function readKeyFile(path: string, flag: string): string {
  let data: Uint8Array;
  try {
    data = readLimited(path, MAX_KEY_FILE_BYTES, 'too large');
  } catch {
    throw new UsageError(`The value given with ${flag} is neither a pqkit key nor a readable key file.`);
  }
  return new TextDecoder().decode(data);
}

function publicKeyFrom(value: string | undefined, flag: string): string {
  if (!value) throw new UsageError(`Give a public key with ${flag} (as text or as a file).`);
  if (KEY_TEXT.test(value)) return value;
  return readKeyFile(value, flag);
}

function secretKeyFrom(value: string | undefined): string {
  if (value && KEY_TEXT.test(value)) {
    throw new UsageError('Do not type a secret key on the command line: it is saved in your shell history. Pass a file with -k or set PQKIT_SECRET_KEY.');
  }
  if (value) return readKeyFile(value, '-k');
  if (process.env.PQKIT_SECRET_KEY) {
    console.error('Using the secret key from PQKIT_SECRET_KEY.');
    const key = process.env.PQKIT_SECRET_KEY;
    delete process.env.PQKIT_SECRET_KEY;
    return key;
  }
  throw new UsageError('Give a secret key file with -k, or set PQKIT_SECRET_KEY.');
}

function runKeygen(kind: string | undefined, out: string | undefined, force: boolean, high: boolean): void {
  if (kind !== 'encryption' && kind !== 'signing') throw new UsageError('Say which kind: pqkit keygen encryption, or pqkit keygen signing.');
  const strength = high ? 'high' : 'standard';
  const pair = kind === 'encryption' ? generateEncryptionKeys({ strength }) : generateSigningKeys({ strength });
  if (out === undefined) {
    // Printing a secret key into a pipe usually means a CI log or a file anyone can read.
    if (!process.stdout.isTTY) throw new UsageError('Without -o the new secret key is only shown on a terminal. Use -o <name> to write key files.');
    console.log(`${dim('public key (share this)')}\n${pair.publicKey}\n\n${dim('secret key (keep this private)')}\n${pair.secretKey}`);
    return;
  }
  if (out.endsWith('/')) throw new UsageError('-o takes a name for the pair, not a folder: for example -o keys/mine.');
  const secretPath = `${out}.key`;
  const publicPath = `${out}.pub`;
  for (const path of [publicPath, secretPath]) checkTarget(path, force);
  // Both files are written out in full before either takes its final name, so a full
  // disk or a size limit cannot leave half a pair or replace half of an old one.
  const secretTemporary = writeTemporary(secretPath, `${pair.secretKey}\n`, true);
  let publicTemporary: string;
  try {
    publicTemporary = writeTemporary(publicPath, `${pair.publicKey}\n`, false);
  } catch (error) {
    removeTemporary(secretTemporary);
    throw error;
  }
  try {
    moveIntoPlace(publicTemporary, publicPath, force);
  } catch (error) {
    removeTemporary(secretTemporary);
    throw error;
  }
  try {
    moveIntoPlace(secretTemporary, secretPath, force);
  } catch (error) {
    // The public key is already in place and its secret key is not: say so plainly.
    let removed = false;
    if (!force) {
      try {
        unlinkSync(publicPath);
        removed = true;
      } catch {}
    }
    const state = removed ? 'No key files were left behind.' : `${shown(publicPath)} was written and has no matching secret key: delete it.`;
    throw new UsageError(`${error instanceof Error ? error.message : 'Cannot write the secret key.'} ${state}`);
  }
  console.log(`${green('Created')} ${shown(out)}.pub ${dim('(share this)')} and ${shown(out)}.key ${dim('(keep this private)')}`);
}

function severityLabel(severity: Severity): string {
  if (severity === 'high') return red(bold('HIGH  '));
  if (severity === 'medium') return yellow(bold('MEDIUM'));
  return dim(bold('LOW   '));
}

function printList(lines: string[], showAll: boolean, limit: number): void {
  const shown = showAll ? lines : lines.slice(0, limit);
  for (const line of shown) console.log(line);
  if (shown.length < lines.length) console.log(dim(`        ... and ${lines.length - shown.length} more (use --all)`));
}

function packageVersion(): string {
  try {
    const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
    return typeof version === 'string' ? version : 'unknown';
  } catch {
    return 'unknown';
  }
}

// CI systems read some lines of a log as commands ("::error::" at the start of a line on
// GitHub, "##vso[" anywhere on Azure). Text from scanned files must never form one.
const inert = (text: string) => text.replace(/^(\s*):(?=:)/, '$1: ').replace(/##(?=\w*\[)/g, '# #');

function printScan(result: ReturnType<typeof scan>, showAll: boolean, seconds: string): void {
  console.log(`\n${bold('pqkit scan')}  ${shown(result.root)}`);
  console.log(dim(`${result.filesScanned} files read in ${seconds}s`));
  const { byType, unread, folders, testFiles } = result.skipped;
  if (byType > 0) console.log(dim(`${byType} files skipped by type (documentation, images, lockfiles, minified files)`));
  if (testFiles > 0) console.log(dim(`${testFiles} test files not read (--no-tests)`));
  if (folders.length > 0) {
    const names = (showAll ? folders : folders.slice(0, 6)).map(inert).join(', ');
    console.log(dim(`${folders.length} folders skipped by name: ${names}${!showAll && folders.length > 6 ? ', ... (use --all)' : ''}`));
  }
  if (unread.length > 0) {
    console.log(yellow(`${unread.length} files could not be read:`));
    printList(unread.map((entry) => `        ${inert(entry.file)}  ${dim(`(${entry.reason})`)}`), showAll, 5);
  }
  if (result.silenced.length > 0) {
    console.log(yellow(`${result.silenced.length} findings silenced with pqkit-ignore:`));
    printList(result.silenced.map((finding) => `        ${inert(finding.file)}:${finding.line}  ${dim(finding.title)}`), showAll, 5);
  }
  if (result.commented.length > 0) {
    console.log(dim(`${result.commented.length} matches inside comments, not counted${showAll ? ':' : ' (use --all to list them)'}`));
    if (showAll) for (const finding of result.commented) console.log(dim(`        ${inert(finding.file)}:${finding.line}  ${finding.title}`));
  }
  console.log('');

  const groups = new Map<Kind, Finding[]>();
  for (const finding of result.findings) {
    const list = groups.get(finding.kind) ?? [];
    list.push(finding);
    groups.set(finding.kind, list);
  }

  const row = (finding: Finding, more: number[] = []) => {
    const rest = more.length === 0 ? '' : `  (+${more.length} more in this file: line${more.length === 1 ? '' : 's'} ${more.slice(0, 5).join(', ')}${more.length > 5 ? ', ...' : ''})`;
    console.log(`        ${inert(finding.file)}${finding.line ? `:${finding.line}` : ''}  ${dim(finding.title + rest)}`);
    if (finding.excerpt) console.log(`            ${dim(inert(finding.excerpt))}`);
  };

  for (const [kind, findings] of groups) {
    const info = KINDS[kind];
    const main = findings.filter((finding) => !finding.test && !finding.named);
    const names = findings.filter((finding) => !finding.test && finding.named);
    const tests = findings.length - main.length - names.length;
    const count = [`${main.length} found`, names.length > 0 ? `${names.length} more by name only` : '', tests > 0 ? `${tests} more in test files` : ''].filter(Boolean).join(', ');
    console.log(`${severityLabel(info.severity)}  ${bold(info.heading)}  ${dim(count)}`);
    console.log(`        ${info.why}`);
    console.log(`        ${cyan('Fix:')} ${info.fix}\n`);
    const NAMED = '        Named only (no call, import or setting on the line):';
    if (showAll) {
      for (const finding of main) row(finding);
      if (names.length > 0) console.log(dim(`${main.length > 0 ? '\n' : ''}${NAMED}`));
      for (const finding of names) row(finding);
      if (tests > 0) console.log(dim('\n        In test files:'));
      for (const finding of findings) if (finding.test) row(finding);
    } else {
      // The same thing found again in the same file is one row.
      const collapsed = (list: Finding[], limit: number) => {
        const rows = new Map<string, { first: Finding; more: number[] }>();
        for (const finding of list) {
          const key = `${finding.file}\n${finding.title}`;
          const entry = rows.get(key);
          if (entry) entry.more.push(finding.line);
          else rows.set(key, { first: finding, more: [] });
        }
        const listed = [...rows.values()];
        for (const entry of listed.slice(0, limit)) row(entry.first, entry.more);
        const hidden = listed.slice(limit).reduce((sum, entry) => sum + 1 + entry.more.length, 0);
        if (hidden > 0) console.log(dim(`        ... and ${hidden} more (use --all)`));
      };
      collapsed(main, GROUP_LIMIT);
      if (names.length > 0) console.log(dim(`${main.length > 0 ? '\n' : ''}${NAMED}`));
      collapsed(names, NAMED_LIMIT);
      if (tests > 0) console.log(dim(`        ${tests} in test files (use --all to list them, --no-tests to leave them out)`));
    }
    console.log('');
  }

  if (result.quantumSafe.length > 0) {
    console.log(`${bold('NOTE  ')}  ${bold('Post-quantum names mentioned (not checked to be in use)')}  ${dim(`${result.quantumSafe.length} found`)}`);
    printList(result.quantumSafe.map((hit) => `        ${inert(hit.file)}:${hit.line}  ${dim(inert(hit.excerpt))}`), showAll, 10);
    console.log('');
  }

  const { high, medium, low } = result.summary;
  if (high + medium + low === 0) {
    const gaps = [
      result.silenced.length > 0 ? `${result.silenced.length} silenced` : '',
      result.commented.length > 0 ? `${result.commented.length} in comments` : '',
      folders.length > 0 ? `${folders.length} folders not checked` : '',
      byType > 0 ? `${byType} files skipped by type` : '',
      testFiles > 0 ? `${testFiles} test files not read` : '',
    ].filter(Boolean);
    if (gaps.length === 0) console.log(`${green('No findings')} in the files that were read. This checks your own source and`);
    else console.log(`${bold('No findings')} in the files that were read (${gaps.join(', ')}). This checks your own source and`);
    console.log('config. It cannot see inside installed packages or the HTTPS your hosting provider handles.');
  } else {
    const tally = (keep: (finding: Finding) => boolean) => {
      const sum = { high: 0, medium: 0, low: 0 };
      for (const finding of result.findings) if (keep(finding)) sum[finding.severity]++;
      return sum;
    };
    const used = tally((finding) => !finding.test && !finding.named);
    const names = tally((finding) => !finding.test && !!finding.named);
    const t = result.inTests;
    console.log(`${bold('Total')}  ${red(`${used.high} high`)}  ${yellow(`${used.medium} medium`)}  ${dim(`${used.low} low`)}`);
    const extra = [
      names.high + names.medium + names.low > 0 ? `${names.high} high, ${names.medium} medium, ${names.low} low by name only` : '',
      t.high + t.medium + t.low > 0 ? `${t.high} high, ${t.medium} medium, ${t.low} low in test files` : '',
    ].filter(Boolean);
    if (extra.length > 0) console.log(dim(`plus ${extra.join(' and ')}, which --fail-on also counts`));
    console.log(dim('This is a text search of your own source and config: each result is a place to look,'));
    console.log(dim('not proof of a weakness. Add "pqkit-ignore" on a line to silence it.'));
  }
}

// Code scanning reads locations as paths from the repository root, which in CI is the
// working directory. A folder outside it keeps paths relative to itself.
function sarifBase(target: string): string {
  if (!statSync(target).isDirectory()) return '';
  const base = relative(process.cwd(), resolve(target));
  return base.startsWith('..') || isAbsolute(base) ? '' : base;
}

function inspectFile(path: string): number {
  let file: number;
  try {
    file = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (error) {
    if (errorCode(error) === 'ENOENT') throw new UsageError(`No such file: ${shown(path)}`);
    throw new UsageError(`Cannot read ${shown(path)} (${errorCode(error) ?? 'error'})`);
  }
  const header = new Uint8Array(6);
  let read = 0;
  try {
    if (!fstatSync(file).isFile()) throw new UsageError(`Not a file: ${shown(path)}`);
    read = readSync(file, header, 0, 6, 0);
  } finally {
    closeSync(file);
  }
  const info = inspect(header.subarray(0, read));
  if (!info) {
    console.log(`${shown(path)} is not a pqkit file.`);
    return 1;
  }
  console.log(`${shown(path)}\n  type        ${info.type === 'sealed' ? 'encrypted data' : info.type === 'signed-sealed' ? 'signed and encrypted data' : 'signature'}\n  format      version ${info.version}, suite ${info.suite} (${info.strength} strength)\n  algorithms  ${info.algorithms}`);
  if (info.algorithms === 'unknown') {
    console.log('  This copy of pqkit does not understand that version or suite.');
    return 1;
  }
  return 0;
}

// Which options and how many file names each command takes. Anything else is an error:
// an option that silently did nothing, or was silently replaced by a later copy, could
// swap the trusted key or the output path without anyone noticing.
const COMMANDS: Record<string, { options: string[]; names: [number, number] }> = {
  keygen: { options: ['out', 'force', 'high'], names: [1, 1] },
  encrypt: { options: ['recipient', 'sign-key', 'out', 'context', 'force'], names: [1, 1] },
  decrypt: { options: ['key', 'from', 'out', 'context', 'force'], names: [1, 1] },
  sign: { options: ['key', 'out', 'context', 'force'], names: [1, 1] },
  verify: { options: ['public', 'context'], names: [1, 2] },
  inspect: { options: [], names: [1, 1] },
  scan: { options: ['json', 'sarif', 'cbom', 'all', 'no-tests', 'fail-on'], names: [0, 1] },
};

function main(): number {
  const { values, positionals, tokens } = parseArgs({
    allowPositionals: true,
    tokens: true,
    options: {
      out: { type: 'string', short: 'o' },
      recipient: { type: 'string', short: 'r' },
      key: { type: 'string', short: 'k' },
      public: { type: 'string', short: 'p' },
      'sign-key': { type: 'string' },
      from: { type: 'string' },
      context: { type: 'string' },
      force: { type: 'boolean', default: false },
      high: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      sarif: { type: 'boolean', default: false },
      cbom: { type: 'boolean', default: false },
      all: { type: 'boolean', default: false },
      'fail-on': { type: 'string' },
      'no-tests': { type: 'boolean' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const [command, first, second] = positionals;
  const force = values.force ?? false;
  const options = values.context === undefined ? {} : { context: values.context };

  // Help is only an answer to a bare "pqkit" or "pqkit help": a command line that lost
  // its command must not look like a check that passed.
  if (command === undefined || command === 'help') {
    const bare = tokens.every((token) => (token.kind === 'option' ? token.name === 'help' : token.kind === 'positional' && token.index === 0));
    if (!bare) throw new UsageError('No command was given. Run "pqkit help".');
    console.log(HELP);
    return 0;
  }
  // A stray --help must never turn a failed check into exit code 0.
  if (values.help) throw new UsageError('--help cannot be combined with a command. Run "pqkit help".');
  if (!Object.hasOwn(COMMANDS, command)) throw new UsageError(`Unknown command "${shown(command).slice(0, 40)}". Run pqkit help.`);
  const rules = COMMANDS[command];
  const seen = new Set<string>();
  for (const token of tokens) {
    if (token.kind !== 'option') continue;
    if (seen.has(token.name)) throw new UsageError(`--${token.name} was given more than once.`);
    if (!rules.options.includes(token.name)) throw new UsageError(`--${token.name} cannot be used with "${command}".`);
    seen.add(token.name);
  }
  if (positionals.length - 1 > rules.names[1]) throw new UsageError(`Too many arguments for "${command}". If a file name starts with a dash, put -- before it.`);
  for (const name of ['out', 'key', 'recipient', 'public'] as const) {
    if (values[name] === '') throw new UsageError(`--${name} was given an empty value.`);
    // "-o=name" is read by the option parser as the value "=name".
    if (values[name]?.startsWith('=')) throw new UsageError(`Write the value of --${name} after a space, without "=".`);
  }
  // Node replaces bytes that are not valid text, so such a name would open a different file.
  for (const name of [...positionals, values.out, values.key, values.recipient, values.public]) {
    if (name?.includes('\ufffd')) throw new UsageError('A file name is not valid text. Rename the file.');
  }
  // The same replacement would make different contexts equal.
  if (values.context === '') throw new UsageError('--context was given an empty value.');
  if (values.context?.includes('\ufffd')) throw new UsageError('--context must be valid text.');

  switch (command) {
    case 'keygen':
      runKeygen(first, values.out, force, values.high ?? false);
      return 0;

    case 'encrypt': {
      if (!first) throw new UsageError('Which file? pqkit encrypt -r <public key> <file>');
      const output = values.out ?? `${first}.pqk`;
      refuseOverwrite(output, first, values.recipient);
      checkTarget(output, force);
      const recipient = publicKeyFrom(values.recipient, '-r');
      const signKey = values['sign-key'];
      if (signKey !== undefined) {
        if (signKey === '' || KEY_TEXT.test(signKey)) throw new UsageError('--sign-key takes a file that holds your signing secret key, never the key itself.');
        refuseOverwrite(output, first, signKey);
        writeOutput(output, sealSigned(readInput(first), recipient, readKeyFile(signKey, '--sign-key'), options), force);
        console.log(`${green('Signed and encrypted')} ${shown(first)} -> ${shown(output)}`);
        return 0;
      }
      writeOutput(output, seal(readInput(first), recipient, options), force);
      console.log(`${green('Encrypted')} ${shown(first)} -> ${shown(output)}`);
      return 0;
    }

    case 'decrypt': {
      if (!first) throw new UsageError('Which file? pqkit decrypt -k <key file> <file>');
      const output = values.out ?? (first.endsWith('.pqk') && !/(^|\/)\.pqk$/.test(first) ? first.slice(0, -4) : `${first}.out`);
      refuseOverwrite(output, first, values.key);
      checkTarget(output, force);
      const input = readInput(first, SIGNED_SEAL_OVERHEAD.high);
      const signed = inspect(input)?.type === 'signed-sealed';
      if (signed && values.from === undefined) {
        throw new UsageError('This file is signed and encrypted. Give the sender\'s public key with --from, so the signature is checked.');
      }
      if (!signed && values.from !== undefined) {
        throw new UsageError('--from was given, but this file is not signed. Decrypt it without --from, and do not trust who sent it.');
      }
      if (signed) {
        writeOutput(output, openSigned(input, secretKeyFrom(values.key), publicKeyFrom(values.from, '--from'), options), force, true);
        console.log(`${green('Decrypted')} ${shown(first)} -> ${shown(output)}, signed by the --from key`);
        return 0;
      }
      writeOutput(output, open(input, secretKeyFrom(values.key), options), force, true);
      console.log(`${green('Decrypted')} ${shown(first)} -> ${shown(output)}`);
      return 0;
    }

    case 'sign': {
      if (!first) throw new UsageError('Which file? pqkit sign -k <key file> <file>');
      const output = values.out ?? `${first}.sig`;
      refuseOverwrite(output, first, values.key);
      checkTarget(output, force);
      writeOutput(output, sign(readInput(first), secretKeyFrom(values.key), options), force);
      console.log(`${green('Signed')} ${shown(first)} -> ${shown(output)}`);
      return 0;
    }

    case 'verify': {
      if (!first) throw new UsageError('Which file? pqkit verify -p <public key> <file> [signature file]');
      const valid = verify(readInput(second ?? `${first}.sig`), readInput(first), publicKeyFrom(values.public, '-p'), options);
      // Scripts should use the exit code. The two messages share no word, so a careless
      // text match on one can never be satisfied by the other.
      console.log(valid ? `${green('Valid')} signature for ${shown(first)}` : `${red('FAILED')}: the signature does not match ${shown(first)}`);
      return valid ? 0 : 1;
    }

    case 'inspect':
      if (!first) throw new UsageError('Which file? pqkit inspect <file>');
      return inspectFile(first);

    case 'scan': {
      const target = first ?? '.';
      if (!existsSync(target)) throw new UsageError(`No such folder: ${shown(target)}`);
      const failOn = values['fail-on'];
      if (failOn !== undefined && !['high', 'medium', 'low'].includes(failOn)) throw new UsageError('--fail-on takes high, medium or low.');
      if ([values.json, values.sarif, values.cbom].filter(Boolean).length > 1) throw new UsageError('Choose one of --json, --sarif and --cbom.');
      const started = performance.now();
      const result = scan(target, { tests: !values['no-tests'] });
      if (values.json) console.log(JSON.stringify(result, null, 2));
      else if (values.sarif) console.log(JSON.stringify(toSarif(result, packageVersion(), sarifBase(target)), null, 2));
      else if (values.cbom) console.log(JSON.stringify(toCbom(result, packageVersion(), { serialNumber: `urn:uuid:${randomUUID()}`, timestamp: new Date().toISOString() }), null, 2));
      else printScan(result, values.all ?? false, ((performance.now() - started) / 1000).toFixed(2));
      const { high, medium, low } = result.summary;
      const failing = failOn === 'high' ? high : failOn === 'medium' ? high + medium : failOn === 'low' ? high + medium + low : 0;
      return failing > 0 ? 1 : 0;
    }

    default:
      throw new UsageError('Unknown command. Run pqkit help.');
  }
}

// Every failure exits with 2, so a crash can never be mistaken for "invalid signature" (1)
// or, worse, success (0).
try {
  process.exitCode = main();
} catch (error) {
  const known = error instanceof UsageError || error instanceof PqkitError;
  const code = errorCode(error);
  const message = known || typeof code === 'string' ? String((error as Error).message).replace(/^pqkit: /, '') : 'unexpected failure';
  const label = process.stderr.isTTY && !process.env.NO_COLOR ? '\x1b[31mError:\x1b[0m' : 'Error:';
  console.error(`${label} ${shown(message)}`);
  process.exitCode = 2;
}
