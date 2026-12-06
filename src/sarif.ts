import { KINDS, RULES } from './rules.js';
import type { Severity } from './rules.js';
import type { Finding, ScanResult } from './scan.js';

// SARIF 2.1.0, the report format GitHub code scanning and most CI dashboards read.

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { high: 'error', medium: 'warning', low: 'note' };
// GitHub sorts security results by this score: 7.0 and above is high, 4.0 medium, below that low.
const SCORE: Record<Severity, string> = { high: '8.0', medium: '5.0', low: '2.0' };

const uri = (file: string) => file.split(/[\\/]/).map(encodeURIComponent).join('/');

function fingerprint(finding: Finding): string {
  let hash = 0x811c9dc5;
  for (const char of `${finding.rule}\n${finding.file}\n${finding.excerpt}`) {
    hash ^= char.codePointAt(0)!;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

// base: the scanned folder's path from the repository root, so that locations are
// relative to the repository and not to the folder that was scanned.
export function toSarif(result: ScanResult, version: string, base = ''): object {
  const prefix = base === '' || base === '.' ? '' : `${uri(base).replace(/\/+$/, '')}/`;
  const used = new Map<string, Finding>();
  for (const finding of result.findings) if (!used.has(finding.rule)) used.set(finding.rule, finding);
  const order = [...RULES.map((rule) => rule.id).filter((id) => used.has(id)), ...[...used.keys()].filter((id) => !RULES.some((rule) => rule.id === id))];
  const index = new Map(order.map((id, i) => [id, i]));

  const rules = order.map((id) => {
    const sample = used.get(id)!;
    const kind = KINDS[sample.kind];
    return {
      id,
      name: id,
      shortDescription: { text: sample.title },
      fullDescription: { text: kind.why },
      help: { text: `${kind.why}\n\nFix: ${kind.fix}` },
      defaultConfiguration: { level: LEVEL[sample.severity] },
      properties: { tags: ['security', 'cryptography', 'post-quantum', sample.kind], 'security-severity': SCORE[sample.severity] },
    };
  });

  const results = result.findings.map((finding) => ({
    ruleId: finding.rule,
    ruleIndex: index.get(finding.rule),
    level: LEVEL[finding.severity],
    message: { text: `${finding.title}${finding.named ? ' (named only: no call, import or setting on this line)' : ''}. ${KINDS[finding.kind].why}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: prefix + uri(finding.file), uriBaseId: '%SRCROOT%' },
          ...(finding.line > 0 ? { region: { startLine: finding.line } } : {}),
        },
      },
    ],
    partialFingerprints: { 'pqkit/v1': fingerprint(finding) },
    properties: { evidence: finding.named ? 'name' : 'use' },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'pqkit', version, informationUri: 'https://github.com/loperdev/pqkit', rules } },
        results,
      },
    ],
  };
}
