// Measures the scanner against real repositories pinned in realworld.json.
//
//   node bench/realworld.mjs fetch             clone each repository at its pinned commit
//   node bench/realworld.mjs sample [repo]     print the sampled findings that have no label yet
//   node bench/realworld.mjs check [--cli f]   report counts and how the labelled findings fare
//   node bench/realworld.mjs check --save      also record the counts as the new baseline
//
// labels.json holds a verdict for a fixed sample of findings in each repository:
//   headline   use      code or configuration that uses classical public-key cryptography
//              mention  names a real classical algorithm, but as a type, a message or a list
//                       of what is supported, not a use
//              wrong    not classical public-key cryptography, or filed under the wrong kind
//   A finding the scanner marks as named only must never carry the label use.
//   commented  comment | code       tests  test | not-test
// The repositories are only ever read as text and nothing from them is run. They are kept
// outside this project (PQKIT_REALWORLD, or ~/.cache/pqkit/realworld) so that no tool run
// here, a test runner for instance, picks up their files.

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const here = new URL('.', import.meta.url).pathname;
const REPOS = JSON.parse(readFileSync(`${here}realworld.json`, 'utf8'));
const LABELS_FILE = `${here}labels.json`;
const BASELINE_FILE = `${here}realworld-baseline.json`;
const LABELS = existsSync(LABELS_FILE) ? JSON.parse(readFileSync(LABELS_FILE, 'utf8')) : {};
const SAMPLE = { headline: 20, commented: 5, tests: 5 };

const LINE_BREAK = new RegExp('\\r\\n|[\\n\\r\\u2028\\u2029]');
const STORE = process.env.PQKIT_REALWORLD || join(homedir(), '.cache', 'pqkit', 'realworld');
const folder = (entry) => join(STORE, entry.repo.replace('/', '__'));
const key = (finding) => `${finding.file}:${finding.line}:${finding.rule}`;
const order = (finding) => createHash('sha256').update(key(finding)).digest('hex');

function fetch() {
  for (const entry of REPOS) {
    const dir = folder(entry);
    if (existsSync(`${dir}/.git`)) continue;
    mkdirSync(dir, { recursive: true });
    const git = (...args) => execFileSync('git', ['-C', dir, ...args], { stdio: ['ignore', 'ignore', 'inherit'] });
    git('init', '-q');
    git('remote', 'add', 'origin', `https://github.com/${entry.repo}.git`);
    git('fetch', '-q', '--depth', '1', 'origin', entry.commit);
    git('-c', 'advice.detachedHead=false', 'checkout', '-q', 'FETCH_HEAD');
    console.log(`fetched ${entry.repo} at ${entry.commit.slice(0, 7)}`);
  }
}

async function scanRepo(entry, cli) {
  if (!existsSync(`${folder(entry)}/.git`)) throw new Error(`${entry.repo} is not fetched: run "node bench/realworld.mjs fetch"`);
  if (cli) {
    const run = spawnSync(process.execPath, [cli, 'scan', folder(entry), '--json'], { encoding: 'utf8', maxBuffer: 1 << 30 });
    if (run.status !== 0 && run.status !== 1) throw new Error(`${cli} failed on ${entry.repo}: ${run.stderr}`);
    return JSON.parse(run.stdout);
  }
  const { scan } = await import('../dist/scan.js');
  return scan(folder(entry));
}

function lists(result) {
  const real = result.findings.filter((finding) => finding.kind !== 'dependency' && finding.kind !== 'unchecked');
  return {
    headline: real.filter((finding) => !finding.test),
    commented: result.commented ?? [],
    tests: real.filter((finding) => finding.test),
  };
}

function sampled(result) {
  const all = lists(result);
  return Object.fromEntries(Object.entries(SAMPLE).map(([name, size]) => [name, [...all[name]].sort((a, b) => order(a).localeCompare(order(b))).slice(0, size)]));
}

async function sample(only) {
  for (const entry of REPOS) {
    if (only && entry.repo !== only) continue;
    const picked = sampled(await scanRepo(entry));
    for (const [name, findings] of Object.entries(picked)) {
      for (const finding of findings) {
        if (LABELS[entry.repo]?.[name]?.[key(finding)]) continue;
        const lines = readFileSync(`${folder(entry)}/${finding.file}`, 'utf8').split(LINE_BREAK);
        console.log(`\n## ${entry.repo} | ${name} | ${key(finding)} | ${finding.title}`);
        for (let n = Math.max(1, finding.line - 2); n <= Math.min(lines.length, finding.line + 1); n++) {
          console.log(`${n === finding.line ? '>' : ' '} ${lines[n - 1].replace(/[^\x20-\x7e]/g, '?').slice(0, 150)}`);
        }
      }
    }
  }
}

async function check(cli, save) {
  const baseline = existsSync(BASELINE_FILE) ? JSON.parse(readFileSync(BASELINE_FILE, 'utf8')) : {};
  const counts = {};
  const totals = { use: 0, mention: 0, wrong: 0 };
  const problems = [];
  const fixed = [];
  let unlabelled = 0;
  let mentionsNamed = 0;
  let headlineTotal = 0;
  let namedTotal = 0;
  console.log('repository                     headline   tests  comments   labelled sample: use mention wrong');
  for (const entry of REPOS) {
    const result = await scanRepo(entry, cli);
    const all = lists(result);
    const now = { headline: all.headline.length, tests: all.tests.length, commented: all.commented.length };
    counts[entry.repo] = now;
    const present = Object.fromEntries(Object.entries(all).map(([name, findings]) => [name, new Set(findings.map(key))]));
    const tally = { use: 0, mention: 0, wrong: 0 };
    const named = new Set(all.headline.filter((finding) => finding.named).map(key));
    headlineTotal += all.headline.length;
    namedTotal += named.size;
    for (const [name, labels] of Object.entries(LABELS[entry.repo] ?? {})) {
      for (const [id, verdict] of Object.entries(labels)) {
        const still = present[name].has(id);
        const good = verdict === 'use' || verdict === 'mention' || verdict === 'comment' || verdict === 'test';
        if (name === 'headline' && still) tally[verdict]++;
        if (name === 'headline' && verdict === 'mention' && named.has(id)) mentionsNamed++;
        if (verdict === 'use' && named.has(id)) problems.push(`${entry.repo}: a real use is marked as named only: ${id}`);
        if (verdict === 'use' && !still) problems.push(`${entry.repo}: a real use is no longer a headline finding: ${id}`);
        if ((verdict === 'comment' || verdict === 'test') && !still && present.headline.has(id)) problems.push(`${entry.repo}: back in the headline: ${id}`);
        if (!good && !still) fixed.push(`${entry.repo}: ${name} ${verdict} no longer reported there: ${id}`);
      }
    }
    for (const [name, findings] of Object.entries(sampled(result))) for (const finding of findings) if (!LABELS[entry.repo]?.[name]?.[key(finding)]) unlabelled++;
    for (const name of Object.keys(totals)) totals[name] += tally[name];
    const was = baseline[entry.repo];
    const delta = (name) => (was && was[name] !== now[name] ? ` (${now[name] - was[name] > 0 ? '+' : ''}${now[name] - was[name]})` : '');
    console.log(`${(entry.repo + (entry.control ? ' *' : '')).padEnd(30)} ${(now.headline + delta('headline')).padStart(8)} ${(now.tests + delta('tests')).padStart(7)} ${(now.commented + delta('commented')).padStart(9)}   ${String(tally.use).padStart(20)} ${String(tally.mention).padStart(7)} ${String(tally.wrong).padStart(5)}`);
  }
  const judged = totals.use + totals.mention + totals.wrong;
  console.log('* control: a project with little cryptography of its own, where few findings are expected\n');
  if (judged > 0) {
    console.log(`Of ${judged} labelled headline findings still reported: ${totals.use} uses (${Math.round((100 * totals.use) / judged)}%), ${totals.mention} mentions (${Math.round((100 * totals.mention) / judged)}%), ${totals.wrong} wrong (${Math.round((100 * totals.wrong) / judged)}%).`);
  }
  if (judged > 0) {
    const main = judged - mentionsNamed;
    console.log(`Named only: ${namedTotal} of ${headlineTotal} headline findings. Of the labelled ones, ${mentionsNamed} of ${totals.mention} mentions are marked named only; the rest of the list is ${totals.use} uses in ${main} (${Math.round((100 * totals.use) / main)}%).`);
  }
  if (unlabelled > 0) console.log(`${unlabelled} sampled findings have no label yet: node bench/realworld.mjs sample`);
  for (const line of fixed) console.log(`improved  ${line}`);
  for (const line of problems) console.log(`REGRESSED ${line}`);
  if (save) writeFileSync(BASELINE_FILE, `${JSON.stringify(counts, null, 2)}\n`);
  process.exitCode = problems.length > 0 ? 1 : 0;
}

const [command, ...rest] = process.argv.slice(2);
if (command === 'fetch') fetch();
else if (command === 'sample') await sample(rest[0]);
else if (command === 'check') await check(rest.includes('--cli') ? rest[rest.indexOf('--cli') + 1] : undefined, rest.includes('--save'));
else console.log('Usage: node bench/realworld.mjs fetch | sample [owner/repo] | check [--cli <cli.js>] [--save]');
