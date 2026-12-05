import { KINDS } from './rules.js';
import type { Finding, ScanResult } from './scan.js';

// CycloneDX 1.6 cryptography bill of materials (CBOM): one component per kind of finding,
// with every place it was found as evidence. The scanner matches text, so a component
// names what a rule looks for ("RSA or ECDSA signing"), not one exact algorithm.

type Properties = Record<string, unknown>;

const algorithm = (primitive: string, functions: string[], extra: Properties = {}): Properties => ({
  assetType: 'algorithm',
  algorithmProperties: { primitive, cryptoFunctions: functions, nistQuantumSecurityLevel: 0, ...extra },
});
const material = (type: string): Properties => ({ assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type } });

const BY_RULE: Record<string, Properties> = {
  'rsa-encryption': algorithm('pke', ['encrypt', 'decrypt']),
  'rsa-encryption-php': algorithm('pke', ['encrypt', 'decrypt']),
  'rsa-encryption-more': algorithm('pke', ['encrypt', 'decrypt']),
  'key-exchange-config': algorithm('pke', ['encrypt', 'decrypt']),
  'sodium-box': algorithm('pke', ['encrypt', 'decrypt']),
  'sodium-box-more': algorithm('pke', ['encrypt', 'decrypt']),
  'kx-keygen': algorithm('key-agree', ['keygen']),
  'signature-keygen': algorithm('signature', ['keygen']),
  'aes-128': algorithm('block-cipher', ['encrypt', 'decrypt'], { parameterSetIdentifier: '128', classicalSecurityLevel: 128, nistQuantumSecurityLevel: 1 }),
  'tls-groups': { assetType: 'protocol', protocolProperties: { type: 'tls' } },
  'tls-groups-more': { assetType: 'protocol', protocolProperties: { type: 'tls' } },
  'classical-negotiation': { assetType: 'protocol', protocolProperties: { type: 'other' } },
  'private-key': material('private-key'),
  'pqkit-secret-key': material('private-key'),
  'ssh-key': material('key'),
  'openssl-keygen': material('key'),
  'key-config': material('key'),
  certificate: { assetType: 'certificate' },
};

const BY_KIND: Record<string, Properties> = {
  'key-exchange': algorithm('key-agree', ['keygen', 'other']),
  signature: algorithm('signature', ['sign', 'verify']),
  'key-material': material('key'),
  symmetric: algorithm('block-cipher', ['encrypt', 'decrypt']),
};

const location = (file: string) => file.split(/[\\/]/).join('/');
const occurrence = (finding: Finding) => ({ location: location(finding.file), ...(finding.line > 0 ? { line: finding.line } : {}) });

export interface CbomOptions {
  // "urn:uuid:..." as RFC 4122 asks. Left out when not given.
  serialNumber?: string;
  timestamp?: string;
}

export function toCbom(result: ScanResult, version: string, options: CbomOptions = {}): object {
  const assets = new Map<string, { sample: Finding; found: Finding[] }>();
  const libraries = new Map<string, { sample: Finding; found: Finding[] }>();
  for (const finding of result.findings) {
    if (finding.kind === 'unchecked') continue;
    const [group, key] = finding.kind === 'dependency' ? [libraries, finding.title.replace(/, lockfile\)$/, ')')] : [assets, finding.rule];
    const entry = group.get(key) ?? { sample: finding, found: [] };
    entry.found.push(finding);
    group.set(key, entry);
  }

  const components: object[] = [];
  for (const [rule, { sample, found }] of assets) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `pqkit:${rule}`,
      name: sample.title,
      description: KINDS[sample.kind].why,
      cryptoProperties: BY_RULE[rule] ?? BY_KIND[sample.kind],
      evidence: { occurrences: found.map(occurrence) },
      properties: [
        { name: 'pqkit:rule', value: rule },
        { name: 'pqkit:severity', value: sample.severity },
      ],
    });
  }
  for (const [title, { found }] of libraries) {
    const split = /^(.*) \(([^()]+)\)$/.exec(title);
    components.push({
      type: 'library',
      'bom-ref': `pqkit:dependency:${title}`,
      name: split ? split[1] : title,
      description: KINDS.dependency.why,
      evidence: { occurrences: found.map(occurrence) },
      properties: [
        { name: 'pqkit:rule', value: 'dependency' },
        { name: 'pqkit:ecosystem', value: split ? split[2] : 'unknown' },
        { name: 'pqkit:severity', value: KINDS.dependency.severity },
      ],
    });
  }

  const unchecked = result.findings.filter((finding) => finding.kind === 'unchecked').length;
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    ...(options.serialNumber ? { serialNumber: options.serialNumber } : {}),
    version: 1,
    metadata: {
      ...(options.timestamp ? { timestamp: options.timestamp } : {}),
      tools: { components: [{ type: 'application', name: 'pqkit', version }] },
      properties: [
        { name: 'pqkit:method', value: 'text search of source and configuration; each occurrence is a place to look, not proof of use' },
        { name: 'pqkit:filesScanned', value: String(result.filesScanned) },
        { name: 'pqkit:notChecked', value: String(unchecked) },
        { name: 'pqkit:silenced', value: String(result.silenced.length) },
      ],
    },
    components,
  };
}
