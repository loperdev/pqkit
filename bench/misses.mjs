// Lists calls into classical public-key packages that Semgrep finds by parsing and the
// scanner does not report on the same line.
//
//   semgrep scan --metrics off --config bench/semgrep-uses.yml --json -o out.json <repos>
//   node bench/misses.mjs out.json
//
// The repositories are the ones bench/realworld.mjs fetches; nothing from them is run.

import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const STORE = process.env.PQKIT_REALWORLD || join(homedir(), '.cache', 'pqkit', 'realworld');
const { scan } = await import('../dist/scan.js');
const results = JSON.parse(readFileSync(process.argv[2], 'utf8')).results;
const byRepo = new Map();
for (const result of results) {
  const [repo, ...rest] = result.path.slice(STORE.length + 1).split('/');
  if (!byRepo.has(repo)) byRepo.set(repo, []);
  byRepo.get(repo).push({ file: rest.join('/'), line: result.start.line, end: result.end.line, text: (readFileSync(result.path, 'utf8').split(/\r\n|[\n\r]/)[result.start.line - 1] ?? '').trim() });
}
let total = 0;
let missed = 0;
let named = 0;
for (const [repo, calls] of byRepo) {
  const found = scan(join(STORE, repo));
  const at = new Map();
  for (const finding of [...found.findings, ...found.commented, ...found.silenced]) at.set(`${finding.file}:${finding.line}`, finding);
  const seen = new Set();
  for (const call of calls) {
    const id = `${call.file}:${call.line}`;
    if (seen.has(id)) continue;
    seen.add(id);
    total++;
    let finding;
    for (let line = call.line; line <= call.end && !finding; line++) finding = at.get(`${call.file}:${line}`);
    if (finding?.named) named++;
    if (finding && !finding.named) continue;
    if (!finding) missed++;
    console.log(`${finding ? 'named ' : 'MISSED'}  ${repo}  ${id}  ${call.text.slice(0, 110)}`);
  }
}
console.log(`\n${total} parsed calls: ${total - missed - named} reported as uses, ${named} reported as named only, ${missed} not reported.`);
