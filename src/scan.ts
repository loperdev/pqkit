import { closeSync, constants, fstatSync, openSync, readFileSync, readSync, readdirSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve } from 'node:path';
import { withoutComments } from './comments.js';
import { anyOf, requiredStrings } from './prefilter.js';
import { HYBRID_NAME, HYBRID_RULES, KINDS, NAMES, QUANTUM_SAFE, RULES } from './rules.js';
import type { Kind, Severity } from './rules.js';
import { isLockfile, isManifest, scanDependencies } from './dependencies.js';

export { KINDS } from './rules.js';
export { toCbom } from './cbom.js';
export type { CbomOptions } from './cbom.js';
export { toSarif } from './sarif.js';
export type { Kind, Severity } from './rules.js';

export interface Finding {
  rule: string;
  kind: Kind;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  excerpt: string;
  // Set when the file looks like a test, fixture or example by its path.
  test?: true;
  // Set when only an algorithm's name was matched: no call, import or setting was seen.
  named?: true;
}

export interface QuantumSafeHit {
  file: string;
  line: number;
  excerpt: string;
}

export interface UnreadFile {
  file: string;
  reason: 'too large' | 'unreadable' | 'symbolic link' | 'not a regular file';
}

export interface ScanResult {
  root: string;
  filesScanned: number;
  skipped: {
    // Documentation, images, lockfiles and minified files, skipped by name.
    byType: number;
    // Files that were meant to be read but could not be.
    unread: UnreadFile[];
    // Folders skipped by name, such as node_modules and build.
    folders: string[];
    // Test files left unread because the scan was run without tests.
    testFiles: number;
  };
  // Findings on lines carrying the pqkit-ignore marker. Not counted in the summary.
  silenced: Finding[];
  // Matches that lie only in a comment. Not counted in the summary.
  commented: Finding[];
  findings: Finding[];
  quantumSafe: QuantumSafeHit[];
  summary: Record<Severity, number>;
  // The part of the summary that comes from test files.
  inTests: Record<Severity, number>;
  // The part of the summary that is names only (see Finding.named), test files included.
  named: Record<Severity, number>;
}

export interface ScanOptions {
  maxFileBytes?: number;
  // false leaves test files unread.
  tests?: boolean;
}

const TEST_FOLDER = /(?:^|\/)(?:tests?|__tests__|__mocks__|specs?|testdata|test[-_]?data|testing|fixtures|e2e|examples?|samples?|certification|conformance|docs?|documentation|man)\//i;
const TEST_FILE = /(?:^|\/)(?:[^/]*[._-](?:tests?|specs?|e2e)\.[^/]+|[^/]+_test\.[a-z]+|test_[^/]+\.py|conftest\.py|[^/]+Tests?\.(?:java|kt|cs|swift|scala)|[^/]+_spec\.rb)$/;

export function isTestFile(file: string): boolean {
  const path = file.replaceAll('\\', '/');
  return TEST_FOLDER.test(path) || TEST_FILE.test(path);
}

const SKIP_DIRECTORIES = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.expo', '.turbo', '.cache', '.vercel',
  'coverage', 'vendor', 'Pods', 'DerivedData', '.venv', 'venv', '__pycache__', 'target', '.gradle', '.idea',
]);

const SKIP_FILES = new Set(['bun.lockb', 'Podfile.lock']);

const SKIP_EXTENSIONS = new Set([
  '.md', '.mdx', '.txt', '.rst', '.adoc', '.asciidoc', '.ronn', '.rdoc', '.1', '.2', '.3', '.4', '.5', '.6', '.7', '.8', '.map', '.snap', '.svg', '.css', '.scss', '.less',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.ico', '.icns', '.pdf', '.zip', '.gz', '.tgz', '.tar', '.7z',
  '.woff', '.woff2', '.ttf', '.otf', '.eot', '.mp3', '.mp4', '.mov', '.wav', '.webm', '.glb', '.gltf', '.bin',
  '.exe', '.dll', '.so', '.dylib', '.a', '.o', '.class', '.jar', '.wasm', '.pyc', '.db', '.sqlite', '.pqk', '.sig',
]);

// Files with these extensions are always read as text, whatever bytes they contain,
// so a stray NUL byte cannot make a source file look like a binary and be passed over.
const SOURCE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.html', '.htm',
  '.py', '.go', '.rs', '.java', '.kt', '.kts', '.scala', '.swift', '.m', '.mm', '.c', '.h', '.cc', '.cpp', '.hpp', '.cs',
  '.rb', '.php', '.pl', '.lua', '.dart', '.ex', '.exs', '.sh', '.bash', '.zsh', '.ps1', '.sql',
  '.json', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg', '.env', '.xml', '.gradle', '.tf', '.properties',
  '.pem', '.crt', '.cer', '.key', '.pub',
]);

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };
const FILE_LIMIT = 20_000_000;
const WINDOW = 2000;
const WINDOW_OVERLAP = 200;
// The marker must stand alone: inside a URL, a path or a longer name it does not count.
const IGNORE_MARKER = /(?<![\w\/.-])pqkit-ignore(?![\w\/.-])/;

// Every character a programming language may treat as the end of a line, so code cannot
// share a "line" with an ignore marker by using an unusual line break.
const LINE_BREAK = /\r\n|[\n\r\u2028\u2029]/;

// Scanned code is untrusted: control and text-direction characters could rewrite the
// terminal or CI log (hide findings, fake a clean result).
const UNSAFE_CHARACTERS = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;

const PRIVATE_KEY_BEGIN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/i;
const PRIVATE_KEY_BODY = /^\s*[A-Za-z0-9+/=]{1,128}\s*$/;

export function printable(text: string): string {
  const result = text.replace(UNSAFE_CHARACTERS, '\ufffd');
  forget();
  return result;
}

// JavaScript keeps the last string a regular expression was run on where any code in the
// process can read it. A match on an empty string replaces it.
function forget(): void {
  /^/.test('');
}

// Scan output ends up in terminals and CI logs, so secret key material is removed
// from a line before anything is matched or quoted from it.
// Rules are matched against the line as written. Redaction is applied only to text that
// is about to be displayed, so it can never remove something a rule would have found.
export function redact(line: string): string {
  const result = hideTokens(
    line
      .replace(/(pqkit-v1-(?:enc|sig)-sec:)[^\s"'`;,)]+/g, '$1[hidden]')
      .replace(/(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)[A-Za-z0-9+\/=\s\\]*/gi, '$1 [hidden] '),
  );
  forget();
  return result;
}

// Quoted lines can hold credentials that have nothing to do with the finding: long
// unbroken tokens and passwords inside URLs are removed before anything is cut out for
// display. Shorter secrets (under 32 characters) cannot be told from ordinary names.
function hideTokens(text: string): string {
  return text
    .replace(/(:\/\/[^\s:/@]{0,200}:)[^\s'"`]{1,300}@/g, '$1[hidden]@')
    .replace(/(:\/\/)[^\s:/@.]{16,200}@/g, '$1[hidden]@')
    .replace(/[A-Za-z0-9+\/=_%-]{32,}/g, '[hidden]');
}

function listFiles(root: string): { files: string[]; byType: number; folders: string[]; links: string[]; unreadable: string[]; special: string[] } {
  const files: string[] = [];
  const folders: string[] = [];
  const links: string[] = [];
  const unreadable: string[] = [];
  const special: string[] = [];
  let byType = 0;
  const pending = [root];
  while (pending.length > 0) {
    const directory = pending.pop()!;
    let entries;
    try {
      entries = readdirSync(directory, { withFileTypes: true });
    } catch {
      unreadable.push(`${relative(root, directory) || '.'}/`);
      continue;
    }
    for (const entry of entries) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRECTORIES.has(entry.name)) folders.push(printable(relative(root, path)));
        else pending.push(path);
      } else if (entry.isFile()) {
        if (isManifest(entry.name)) files.push(path);
        else if (SKIP_FILES.has(entry.name) || entry.name.includes('.min.') || SKIP_EXTENSIONS.has(extname(entry.name).toLowerCase())) byType++;
        else files.push(path);
      } else if (entry.isSymbolicLink()) {
        links.push(path);
      } else {
        special.push(path);
      }
    }
  }
  return { files: files.sort(), byType, folders: folders.sort(), links: links.sort(), unreadable: unreadable.sort(), special: special.sort() };
}

function tidy(text: string): string {
  const trimmed = printable(hideTokens(text.trim().replace(/\s+/g, ' ')));
  return trimmed.length > 140 ? `${trimmed.slice(0, 137)}...` : trimmed;
}

// Long lines are read in overlapping windows so the cost per line stays bounded
// and nothing can hide by sitting far along a line.
function windows(full: string): string[] {
  if (full.length <= WINDOW) return [full];
  // Runs of blanks are collapsed so that padding cannot stretch a match across two windows.
  const line = full.replace(/\s{2,}/g, ' ');
  const parts: string[] = [];
  for (let start = 0; start < line.length; start += WINDOW - WINDOW_OVERLAP) parts.push(line.slice(start, start + WINDOW));
  return parts;
}

function around(text: string, index: number, length: number): string {
  return text.length <= 140 ? text : text.slice(Math.max(0, index - 40), index + length + 60);
}

// The text shown for a match: the same pattern is found again in the redacted text. If
// it is no longer there, the match lay inside something secret and nothing is quoted.
function quote(part: string, pattern: RegExp): string {
  const safe = redact(part);
  const match = pattern.exec(safe);
  return match ? tidy(around(safe, match.index, match[0].length)) : '[hidden]';
}

const CLASSICAL_NAME = /x25519|x448|curve25519|secp\d|prime\d|nistp|p-?(?:256|384|521)|ffdhe/i;

// True when every algorithm group named on the line is a hybrid, such as X25519MLKEM768.
// A post-quantum word on its own, in a comment for instance, does not count.
function onlyHybrids(part: string): boolean {
  let hybrids = 0;
  for (const word of part.split(/[^A-Za-z0-9_.@+-]+/)) {
    if (!CLASSICAL_NAME.test(word)) continue;
    if (!HYBRID_NAME.test(word)) return false;
    hybrids++;
  }
  return hybrids > 0;
}

// See prefilter.ts: no rule can match text that contains none of these strings, so the
// rules are only tried on the few lines that pass this one check.
const QUICK: RegExp | null = (() => {
  const all = new Set<string>();
  for (const rule of RULES) {
    const strings = requiredStrings(rule.pattern);
    if (!strings) return null;
    for (const text of strings) all.add(text);
  }
  return anyOf([...all]);
})();

const ESCAPE = /\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})/g;
const BLOCK_COMMENT = /\/\*.{0,200}?\*\//g;
const MAX_REWRITE = 4000;

// Other ways of writing the same code, tried when the line as written matched nothing:
// character escapes written out and comments between tokens removed.
function rewritten(line: string): string[] {
  if (line.length > MAX_REWRITE) return [];
  const forms: string[] = [];
  if (line.includes('\\')) {
    const plain = line.replace(ESCAPE, (_, long, short, byte) => {
      const code = parseInt(long ?? short ?? byte, 16);
      return code >= 0x20 && code < 0x7f ? String.fromCharCode(code) : ' ';
    });
    if (plain !== line) forms.push(plain);
  }
  if (line.includes('/*')) forms.push(line.replace(BLOCK_COMMENT, ''));
  return forms;
}

// A call that continues on the next line, joined up.
function joined(line: string, next: string | undefined): string[] {
  if (next === undefined || line.length > MAX_REWRITE || next.length > MAX_REWRITE) return [];
  const head = line.trimEnd();
  const tail = next.trimStart();
  return /[(.,=+]$/.test(head) || /^[.(]/.test(tail) ? [head + tail] : [];
}

// One file cannot fill memory or a CI log: past this many, findings are counted, not kept.
const PER_FILE = 1000;

const BARE_CURVE = /^[xX](?:25519|448)$/;
const NAME_CHARACTER = /[A-Za-z0-9_+-]/;

// A curve name that is one half of a hybrid's name, as in MLKEM768-X25519, is not a
// classical key exchange. Only that name is passed over: the rest of the line is still
// matched, so a hybrid name cannot hide other code.
function outsideHybrid(pattern: RegExp, part: string): RegExpExecArray | null {
  let text = part;
  for (let tries = 0; tries < 8; tries++) {
    const match = pattern.exec(text);
    if (!match || !BARE_CURVE.test(match[0])) return match;
    let start = match.index;
    let end = start + match[0].length;
    while (start > 0 && NAME_CHARACTER.test(text[start - 1])) start--;
    while (end < text.length && NAME_CHARACTER.test(text[end])) end++;
    if (!HYBRID_NAME.test(text.slice(start, end))) return match;
    text = text.slice(0, start) + ' '.repeat(end - start) + text.slice(end);
  }
  return pattern.exec(part);
}

// Files where a line is a setting, so an algorithm named there is in use.
const SETTINGS_FILE = /\.(?:conf|cfg|cnf|ini|env|properties|ya?ml|toml|tf|sh|bash|zsh)$|(?:^|\/)[^.\/]+$/i;
const SET_BEFORE = /(?:alg|curve|crv|cipher|kex|kty|group|\benc|\bname|\bhash)\w*["'`]?\s*(?::|(?<![=!<>])=(?![=>~]))\s*[[{(]?\s*["'`]?$/i;
const CALLED_BEFORE = /\w\(\s*["'`]?$/;
const USED_AFTER = /^(?:["'`]?\s*\(|(?:::\w+)*\.\w)/;
const IMPORT_LINE = /^\s*(?:import\b|from\s+\S+\s+import\b|use\s)/;
const CONTEXT = 120;

// True when the match is an algorithm's name standing alone. Anything that looks like a
// call, an import or a setting is not: where unsure, the match counts as a use.
function nameOnly(rule: string, match: RegExpExecArray, part: string, file: string): boolean {
  const names = NAMES[rule];
  if (!names || !names.test(match[0]) || SETTINGS_FILE.test(file) || IMPORT_LINE.test(part)) return false;
  const before = part.slice(Math.max(0, match.index - CONTEXT), match.index);
  const after = part.slice(match.index + match[0].length, match.index + match[0].length + CONTEXT);
  return !SET_BEFORE.test(before) && !CALLED_BEFORE.test(before) && !USED_AFTER.test(after);
}

const EVERY = new Map(RULES.map((rule) => [rule.id, new RegExp(rule.pattern.source, `${rule.pattern.flags}g`)]));
const LATER_TRIES = 20;

// A rule whose first match on a line is a name may match a use further along it.
function usedLater(rule: (typeof RULES)[number], first: RegExpExecArray, part: string, file: string): boolean {
  const every = EVERY.get(rule.id)!;
  every.lastIndex = first.index + Math.max(1, first[0].length);
  for (let tries = 0; tries < LATER_TRIES; tries++) {
    const match = every.exec(part);
    if (!match) return false;
    if (!nameOnly(rule.id, match, part, file)) return true;
    if (match[0].length === 0) every.lastIndex++;
  }
  return true;
}

// One finding per line: the most severe one, and at equal severity a use before a name.
// Rules are listed most severe first, so the first match in a window is its worst.
function matchLine(parts: string[], file: string, line: number, keyData: boolean): Finding | null {
  let worst: Finding | null = null;
  for (const part of parts) {
    if (QUICK && !QUICK.test(part)) continue;
    for (const rule of RULES) {
      const severity = KINDS[rule.kind].severity;
      const gap = worst ? SEVERITY_ORDER[severity] - SEVERITY_ORDER[worst.severity] : -1;
      if (gap > 0 || (gap === 0 && !worst?.named)) break;
      const match = rule.id === 'ecdh' ? outsideHybrid(rule.pattern, part) : rule.pattern.exec(part);
      if (!match) continue;
      if (HYBRID_RULES.includes(rule.id) && onlyHybrids(part)) continue;
      const named = !keyData && nameOnly(rule.id, match, part, file) && !usedLater(rule, match, part, file);
      if (gap === 0 && named) continue;
      const excerpt = keyData ? '[inside a private key]' : rule.sensitive ? tidy(match[0]) : quote(part, rule.pattern);
      worst = { rule: rule.id, kind: rule.kind, severity, title: rule.title, file, line, excerpt };
      if (named) worst.named = true;
    }
    if (worst?.severity === 'high' && !worst.named) break;
  }
  return worst;
}

// Key material is reported wherever it stands, a comment included.
const KEY_MATERIAL = RULES.filter((rule) => rule.sensitive).map((rule) => rule.pattern);

// The line as written, then its other spellings, then the line joined to the next. A
// match found only by joining belongs to the next line when that line has it on its own.
function matchWithNext(line: string, parts: string[], next: string | undefined, file: string, number: number, keyData: boolean): Finding | null {
  const direct = matchLine(parts, file, number, keyData) ?? matchLine(rewritten(line), file, number, keyData);
  if (direct) return direct;
  const across = matchLine(joined(line, next), file, number, keyData);
  if (!across || next === undefined) return across;
  const alone = matchLine(windows(next), file, number + 1, false) ?? matchLine(rewritten(next), file, number + 1, false);
  return alone?.rule === across.rule ? null : across;
}

export function scanText(text: string, file: string): { findings: Finding[]; silenced: Finding[]; commented: Finding[]; quantumSafe: QuantumSafeHit[] } {
  const findings: Finding[] = [];
  const commented: Finding[] = [];
  let code: string[] | null | undefined;
  const silenced: Finding[] = [];
  const quantumSafe: QuantumSafeHit[] = [];
  const name = printable(file);
  const lines = text.split(LINE_BREAK);
  let insideKey = false;
  let dropped = 0;
  for (let index = 0; index < lines.length; index++) {
    // The body of a private key is never quoted, but it is still matched: a fake key
    // header must not be able to switch the scanner off for the lines that follow it.
    const keyData: boolean = insideKey && PRIVATE_KEY_BODY.test(lines[index]);
    insideKey = keyData || PRIVATE_KEY_BEGIN.test(lines[index]);
    const line = lines[index];
    const parts = windows(line);
    let finding = matchWithNext(line, parts, lines[index + 1], name, index + 1, keyData);
    if (finding && !keyData && !insideKey && !IGNORE_MARKER.test(line) && !parts.some((part) => KEY_MATERIAL.some((pattern) => pattern.test(part)))) {
      if (code === undefined) code = withoutComments(lines, file);
      if (code && code[index] !== line) {
        const inCode = matchWithNext(code[index], windows(code[index]), code[index + 1], name, index + 1, false);
        if (!inCode && commented.length < PER_FILE) commented.push(finding);
        finding = inCode;
      }
    }
    if (finding && findings.length >= PER_FILE && !(IGNORE_MARKER.test(line) && !keyData)) {
      dropped++;
      continue;
    }
    if (keyData) {
      if (finding) findings.push(finding);
      continue;
    }
    if (IGNORE_MARKER.test(line)) {
      if (finding && silenced.length < PER_FILE) silenced.push(finding);
      continue;
    }
    // A quantum-safe name is reported, but never hides an old algorithm on the same line.
    for (const part of parts) {
      const safe = quantumSafe.length < PER_FILE ? QUANTUM_SAFE.exec(part) : null;
      if (!safe) continue;
      quantumSafe.push({ file: name, line: index + 1, excerpt: quote(part, QUANTUM_SAFE) });
      break;
    }
    if (finding) findings.push(finding);
  }
  if (dropped > 0) {
    findings.push({ rule: 'more-findings', kind: 'unchecked', severity: KINDS.unchecked.severity, title: `${dropped} more findings in this file are not listed`, file: name, line: 0, excerpt: '' });
  }
  forget();
  return { findings, silenced, commented, quantumSafe };
}

function looksLikeUtf16(content: Buffer): 'le' | 'be' | null {
  const pairs = Math.min(content.length, 4000) >> 1;
  if (pairs < 8) return null;
  let evenZero = 0;
  let oddZero = 0;
  for (let i = 0; i < pairs; i++) {
    if (content[2 * i] === 0) evenZero++;
    if (content[2 * i + 1] === 0) oddZero++;
  }
  if (oddZero > pairs * 0.4 && evenZero < pairs * 0.05) return 'le';
  if (evenZero > pairs * 0.4 && oddZero < pairs * 0.05) return 'be';
  return null;
}

// A file that might be UTF-16 is read both ways, so bytes arranged to look like one
// encoding cannot hide code written in the other. Any other file with zero bytes in it
// (UTF-32, or UTF-16 that starts with non-Latin text) is also read with those bytes
// removed, which leaves its ASCII code readable whatever the encoding.
function decode(content: Buffer): string[] {
  const texts = [content.toString('utf8')];
  const bom = content.length >= 2 ? (content[0] << 8) | content[1] : 0;
  const utf32 = content.length >= 4 && ((bom === 0xfffe && content[2] === 0 && content[3] === 0) || (bom === 0 && content[2] === 0xfe && content[3] === 0xff));
  const start = bom === 0xfffe || bom === 0xfeff ? 2 : 0;
  const utf16 = utf32 ? null : bom === 0xfffe ? 'le' : bom === 0xfeff ? 'be' : looksLikeUtf16(content);
  if (utf16) {
    const body = Buffer.from(content.subarray(start, start + ((content.length - start) & ~1)));
    texts.push((utf16 === 'be' ? body.swap16() : body).toString('utf16le'));
  } else if (content.includes(0)) {
    texts.push(Buffer.from(content.filter((byte) => byte !== 0)).toString('latin1'));
  }
  return texts;
}

function readWhole(file: string, limit: number): Buffer | null {
  return statSync(file).size > limit ? null : readFileSync(file);
}

// A file found by walking the tree is opened without following a link and without
// waiting on a pipe, and checked again once open: it may have been swapped since it was
// listed. Never more than the limit is read. Returns null when it is too large.
function readListed(file: string, limit: number): Buffer | null {
  const handle = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stats = fstatSync(handle);
    if (!stats.isFile()) throw new Error('not a file');
    if (stats.size > limit) return null;
    const content = Buffer.alloc(stats.size);
    let filled = 0;
    while (filled < content.length) {
      const count = readSync(handle, content, filled, content.length - filled, filled);
      if (count === 0) break;
      filled += count;
    }
    return content.subarray(0, filled);
  } finally {
    closeSync(handle);
  }
}

export function scan(path: string, options: ScanOptions = {}): ScanResult {
  const root = resolve(path);
  const limit = options.maxFileBytes ?? FILE_LIMIT;
  const single = statSync(root).isFile();
  const listed = single ? { files: [root], byType: 0, folders: [], links: [], unreadable: [], special: [] } : listFiles(root);
  const findings: Finding[] = [];
  const silenced: Finding[] = [];
  const commented: Finding[] = [];
  const quantumSafe: QuantumSafeHit[] = [];
  const unread: UnreadFile[] = [];
  let filesScanned = 0;
  let testFiles = 0;
  // Anything that could hold code and could not be checked must not pass as clean.
  const unchecked = (file: string, reason: UnreadFile['reason']) => {
    unread.push({ file, reason });
    findings.push({ rule: 'unread-source', kind: 'unchecked', severity: KINDS.unchecked.severity, title: `Not read (${reason})`, file, line: 0, excerpt: '' });
  };
  for (const folder of listed.unreadable) unchecked(printable(folder), 'unreadable');
  for (const link of listed.links) unread.push({ file: printable(relative(root, link)), reason: 'symbolic link' });
  for (const path of listed.special) unread.push({ file: printable(relative(root, path)), reason: 'not a regular file' });
  for (const file of listed.files) {
    const name = printable(single ? file : relative(root, file));
    const test = !single && isTestFile(relative(root, file));
    if (test && options.tests === false) {
      testFiles++;
      continue;
    }
    const add = (list: Finding[], finding: Finding) => list.push(test ? { ...finding, test: true } : finding);
    let texts: string[];
    try {
      const content = single ? readWhole(file, limit) : readListed(file, limit);
      if (content === null) {
        unchecked(name, 'too large');
        continue;
      }
      texts = decode(content);
    } catch {
      unchecked(name, 'unreadable');
      continue;
    }
    filesScanned++;
    // A file read in two encodings must not report the same thing twice.
    const seen = new Set<string>();
    const fresh = (key: string) => !seen.has(key) && seen.add(key) !== undefined;
    const base = basename(file);
    // Lockfiles, and manifests of a type that is otherwise skipped (requirements.txt), are
    // read for package names only.
    const lockfile = isLockfile(base) || SKIP_EXTENSIONS.has(extname(base).toLowerCase());
    for (const hit of scanDependencies(texts[0], base)) {
      const finding: Finding = {
        rule: 'dependency',
        kind: 'dependency',
        severity: KINDS.dependency.severity,
        title: `${printable(hit.name)} (${hit.ecosystem}${hit.locked ? ', lockfile' : ''})`,
        file: name,
        line: hit.line,
        excerpt: tidy(hit.text),
      };
      seen.add(`d:${hit.line}`);
      add(IGNORE_MARKER.test(hit.text) ? silenced : findings, finding);
    }
    for (const text of texts) {
      if (lockfile) break;
      const result = scanText(text, name);
      // A manifest line already listed as a dependency is not listed again as a library name.
      result.findings = result.findings.filter((finding) => !(finding.rule === 'classical-library' && seen.has(`d:${finding.line}`)));
      result.silenced = result.silenced.filter((finding) => !(finding.rule === 'classical-library' && seen.has(`d:${finding.line}`)));
      for (const finding of result.findings) if (fresh(`f:${finding.line}:${finding.rule}`)) add(findings, finding);
      for (const finding of result.silenced) if (fresh(`s:${finding.line}:${finding.rule}`)) add(silenced, finding);
      for (const finding of result.commented) if (fresh(`c:${finding.line}:${finding.rule}`)) add(commented, finding);
      for (const hit of result.quantumSafe) if (fresh(`q:${hit.line}`)) quantumSafe.push(hit);
    }
  }
  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  const summary: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
  const inTests: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
  const named: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
  for (const finding of findings) {
    summary[finding.severity]++;
    if (finding.test) inTests[finding.severity]++;
    if (finding.named) named[finding.severity]++;
  }
  return {
    root: printable(root),
    filesScanned,
    skipped: { byType: listed.byType, unread, folders: listed.folders, testFiles },
    silenced,
    commented,
    findings,
    quantumSafe,
    summary,
    inTests,
    named,
  };
}
