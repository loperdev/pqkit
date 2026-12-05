// A cheap first check for the scanner's rules.
//
// Each rule is a large regular expression, and trying all of them on every line is slow.
// For a rule, this module works out a list of plain strings such that any text the rule
// matches must contain at least one of them. A line that contains none of a rule's
// strings cannot match it, so the rule is not tried. The check only ever skips work: when
// it cannot find good strings for a rule it returns null and the rule is always tried.

const MINIMUM = 2;

// Splits regular expression source at the "|" characters that are not inside a group or class.
function alternatives(source: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inClass = false;
  let current = '';
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    if (char === '\\') {
      current += char + (source[++i] ?? '');
      continue;
    }
    if (inClass) {
      if (char === ']') inClass = false;
    } else if (char === '[') inClass = true;
    else if (char === '(') depth++;
    else if (char === ')') depth--;
    else if (char === '|' && depth === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts;
}

// True when the item ending just before `index` may be absent or repeated zero times.
function optionalAt(source: string, index: number): boolean {
  const next = source[index];
  return next === '?' || next === '*' || next === '{';
}

const shortest = (list: string[]) => list.reduce((least, text) => Math.min(least, text.length), Infinity);

// Strings of which every match of this alternative must contain at least one.
function required(alternative: string): string[] | null {
  const candidates: string[][] = [];
  let run = '';
  const endRun = () => {
    if (run.length >= MINIMUM) candidates.push([run.toLowerCase()]);
    run = '';
  };
  let i = 0;
  while (i < alternative.length) {
    const char = alternative[i];
    if (char === '\\') {
      const next = alternative[i + 1] ?? '';
      i += 2;
      if (next === 'b' || next === 'B') continue;
      if (/[A-Za-z0-9]/.test(next)) {
        // A class such as \d or \s, or a numeric escape: not a fixed character.
        if (next === 'u') i += 4;
        if (next === 'x') i += 2;
        endRun();
        i = skipQuantifier(alternative, i);
        continue;
      }
      i = addLiteral(next, i);
      continue;
    }
    if (char === '[') {
      i++;
      while (i < alternative.length && alternative[i] !== ']') i += alternative[i] === '\\' ? 2 : 1;
      i++;
      endRun();
      i = skipQuantifier(alternative, i);
      continue;
    }
    if (char === '(') {
      const close = closing(alternative, i);
      const body = alternative.slice(i + 1, close);
      i = close + 1;
      endRun();
      const optional = optionalAt(alternative, i);
      i = skipQuantifier(alternative, i);
      if (optional || /^\?(?:[=!]|<[=!])/.test(body)) continue;
      const inner = body.startsWith('?:') ? body.slice(2) : body.startsWith('?<') ? body.slice(body.indexOf('>') + 1) : body;
      const union: string[] = [];
      let complete = true;
      for (const part of alternatives(inner)) {
        const found = required(part);
        if (!found) {
          complete = false;
          break;
        }
        union.push(...found);
      }
      if (complete) candidates.push(union);
      continue;
    }
    if (char === '^' || char === '$') {
      i++;
      continue;
    }
    if (char === '.') {
      i++;
      endRun();
      i = skipQuantifier(alternative, i);
      continue;
    }
    i = addLiteral(char, i + 1);
  }
  endRun();
  let best: string[] | null = null;
  for (const candidate of candidates) {
    if (!best || shortest(candidate) > shortest(best)) best = candidate;
  }
  return best;

  function addLiteral(literal: string, after: number): number {
    if (optionalAt(alternative, after)) {
      endRun();
      return skipQuantifier(alternative, after);
    }
    run += literal;
    if (alternative[after] === '+') {
      // The character is present, but repeated: the run cannot continue past it.
      endRun();
      return skipQuantifier(alternative, after);
    }
    return after;
  }
}

function closing(source: string, open: number): number {
  let depth = 0;
  let inClass = false;
  for (let i = open; i < source.length; i++) {
    const char = source[i];
    if (char === '\\') i++;
    else if (inClass) inClass = char !== ']';
    else if (char === '[') inClass = true;
    else if (char === '(') depth++;
    else if (char === ')' && --depth === 0) return i;
  }
  return source.length;
}

function skipQuantifier(source: string, index: number): number {
  let i = index;
  if (source[i] === '{') {
    while (i < source.length && source[i] !== '}') i++;
    i++;
  } else if (source[i] === '?' || source[i] === '*' || source[i] === '+') i++;
  if (source[i] === '?') i++;
  return i;
}

export function requiredStrings(pattern: RegExp): string[] | null {
  const all = new Set<string>();
  for (const alternative of alternatives(pattern.source)) {
    const found = required(alternative);
    if (!found) return null;
    for (const text of found) all.add(text);
  }
  return [...all];
}

// A regular expression that matches wherever one of the strings appears, ignoring case.
export function anyOf(strings: string[]): RegExp {
  return new RegExp(strings.map((text) => text.replace(/[.*+?^${}()|[\]\\\/-]/g, '\\$&')).join('|'), 'i');
}
