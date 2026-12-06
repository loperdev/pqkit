// Finds the comments in a source file, so that a match which lies only in a comment can be
// reported apart from the rest. Every doubtful case is read as code: a string that is not
// closed on its line runs to the end of the line, and a comment marker counts only where
// code can stand. Wrongly calling code a comment would hide it; the reverse only adds noise.

interface Syntax {
  slash?: boolean;
  block?: boolean;
  // 'line': only a line that starts with the marker, for formats with no quoting rules.
  hash?: boolean | 'line';
  // Quote characters whose strings run over several lines.
  multi?: string;
  // """ and ''' strings.
  triple?: boolean;
  regex?: boolean;
}

const C: Syntax = { slash: true, block: true };
const SCRIPT: Syntax = { slash: true, block: true, multi: '`', regex: true };
const TEXT_BLOCKS: Syntax = { slash: true, block: true, triple: true };
const HASH: Syntax = { hash: true };
const HASH_TRIPLE: Syntax = { hash: true, triple: true };
const LINES: Syntax = { hash: 'line' };

const SYNTAX: Record<string, Syntax> = {
  '.js': SCRIPT, '.mjs': SCRIPT, '.cjs': SCRIPT, '.jsx': SCRIPT, '.ts': SCRIPT, '.mts': SCRIPT, '.cts': SCRIPT, '.tsx': SCRIPT,
  '.go': { slash: true, block: true, multi: '`' },
  '.java': TEXT_BLOCKS, '.kt': TEXT_BLOCKS, '.kts': TEXT_BLOCKS, '.scala': TEXT_BLOCKS, '.swift': TEXT_BLOCKS, '.dart': TEXT_BLOCKS,
  '.c': C, '.h': C, '.cc': C, '.cpp': C, '.hpp': C, '.cs': C, '.m': C, '.mm': C, '.rs': C,
  '.php': { slash: true, block: true, hash: true },
  '.tf': { slash: true, block: true, hash: true },
  '.py': HASH_TRIPLE, '.gql': HASH_TRIPLE, '.graphql': HASH_TRIPLE, '.toml': HASH_TRIPLE, '.ex': HASH_TRIPLE, '.exs': HASH_TRIPLE,
  '.rb': HASH, '.pl': HASH, '.sh': HASH, '.bash': HASH, '.zsh': HASH, '.yaml': HASH, '.yml': HASH,
  '.ini': LINES, '.conf': LINES, '.cfg': LINES, '.env': LINES, '.properties': LINES,
};

// A slash with another after it on the line is read as a regular expression, even where
// it is a division: that can only keep a comment as code, never the reverse.
// A line cannot make the search for a closing slash cost more than this much work.
const REGEX_REACH = 1000;
const REGEX_MISSES = 20;

function regexEnd(line: string, start: number): number {
  let inClass = false;
  const stop = Math.min(line.length, start + REGEX_REACH);
  for (let i = start + 1; i < stop; i++) {
    const c = line[i];
    if (c === '\\') i++;
    else if (inClass) inClass = c !== ']';
    else if (c === '[') inClass = true;
    else if (c === '/') return i + 1;
  }
  return -1;
}

// The lines of a file with every comment replaced by spaces, or null for a kind of file
// whose comments are not known. A line with no comment is returned as the same string.
export function withoutComments(lines: string[], file: string): string[] | null {
  const dot = file.lastIndexOf('.');
  const syntax = dot < 0 ? undefined : SYNTAX[file.slice(dot).toLowerCase()];
  if (!syntax) return null;
  const result: string[] = [];
  let block = false;
  let open = '';
  for (const line of lines) {
    if (syntax.hash === 'line') {
      result.push(/^\s*#/.test(line) ? '' : line);
      continue;
    }
    const length = line.length;
    let kept = '';
    let from = 0;
    const cut = (start: number, end: number) => {
      kept += line.slice(from, start) + ' '.repeat(end - start);
      from = end;
    };
    let i = 0;
    let misses = 0;
    while (i < length) {
      if (block) {
        const end = line.indexOf('*/', i);
        block = end < 0;
        cut(i, block ? length : end + 2);
        i = from;
        continue;
      }
      if (open) {
        while (i < length && !line.startsWith(open, i)) i += line[i] === '\\' ? 2 : 1;
        if (i < length) {
          i += open.length;
          open = '';
        }
        continue;
      }
      const c = line[i];
      if (c === '"' || c === "'" || (syntax.multi && syntax.multi.includes(c))) {
        if (syntax.triple && c !== '`' && line.startsWith(c + c + c, i)) {
          open = c + c + c;
          i += 3;
        } else if (syntax.multi && syntax.multi.includes(c)) {
          open = c;
          i++;
        } else {
          i++;
          while (i < length && line[i] !== c) i += line[i] === '\\' ? 2 : 1;
          i++;
        }
        continue;
      }
      if (c === '/' && line[i + 1] === '/' && syntax.slash && line[i - 1] !== ':' && line[i - 1] !== '\\') {
        cut(i, length);
        break;
      }
      if (c === '/' && line[i + 1] === '*' && syntax.block && line[i - 1] !== '\\') {
        const end = line.indexOf('*/', i + 2);
        block = end < 0;
        cut(i, block ? length : end + 2);
        i = from;
        continue;
      }
      if (c === '#' && syntax.hash && line[i + 1] !== '[' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
        cut(i, length);
        break;
      }
      if (c === '/' && syntax.regex) {
        const end = regexEnd(line, i);
        if (end > 0) {
          i = end;
          continue;
        }
        // Too many slashes that close nothing: the rest of the line is kept as code.
        if (++misses > REGEX_MISSES) break;
      }
      i++;
    }
    result.push(from === 0 ? line : kept + line.slice(from));
  }
  return result;
}
