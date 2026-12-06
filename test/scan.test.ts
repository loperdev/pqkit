import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { anyOf, requiredStrings } from '../src/prefilter.js';
import { withoutComments } from '../src/comments.js';
import { RULES } from '../src/rules.js';
import { spawnSync } from 'node:child_process';
import { isTestFile, redact, scan, scanText } from '../src/scan.js';

function rulesFor(line: string): string[] {
  return scanText(line, 'x').findings.map((finding) => finding.rule);
}

describe('rules', () => {
  const cases: [string, string][] = [
    ["const out = crypto.publicEncrypt(key, data)", 'rsa-encryption'],
    ["{ name: 'RSA-OAEP', hash: 'SHA-256' }", 'rsa-encryption'],
    ["const ecdh = crypto.createECDH('prime256v1')", 'ecdh'],
    ["await subtle.deriveBits({ name: 'ECDH', public: pk }, sk, 256)", 'ecdh'],
    ["const shared = x25519.getSharedSecret(a, b)", 'ecdh'],
    ["crypto.generateKeyPairSync('x25519')", 'kx-keygen'],
    ["const dh = crypto.createDiffieHellman(2048)", 'diffie-hellman'],
    ["ssl_ecdh_curve X25519:prime256v1;", 'tls-groups'],
    ["RSA_public_encrypt(len, from, to, rsa, RSA_PKCS1_PADDING);", 'rsa-encryption'],
    ["sodium.crypto_box_seal(message, publicKey)", 'sodium-box'],
    ["KexAlgorithms curve25519-sha256", 'tls-groups-more'],
    ["-----BEGIN RSA PRIVATE KEY-----", 'private-key'],
    ["-----BEGIN CERTIFICATE-----", 'certificate'],
    ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc user@host", 'ssh-key'],
    ["openssl genrsa -out key.pem 4096", 'openssl-keygen'],
    ["jwt.sign(payload, key, { algorithm: 'RS256' })", 'jwt-algorithm'],
    ["new SignJWT(claims).setProtectedHeader({ alg: \"ES256\" })", 'jwt-algorithm'],
    ["crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", 'signature-keygen'],
    ["key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", 'signature-keygen'],
    ["const signer = crypto.createSign('RSA-SHA256')", 'classical-signing'],
    ['import "crypto/ecdsa"', 'classical-library'],
    ["import { secp256k1 } from '@noble/curves/secp256k1.js'", 'classical-library'],
    ["const curve = 'secp256k1'", 'elliptic-curve'],
    ["crypto.createCipheriv('aes-128-gcm', key, iv)", 'aes-128'],
  ];

  for (const [line, rule] of cases) {
    it(`flags ${rule}: ${line.slice(0, 50)}`, () => {
      expect(rulesFor(line)).toEqual([rule]);
    });
  }

  it('leaves ordinary and already-safe code alone', () => {
    for (const line of [
      "const user = await db.user.findFirst({ where: { id } })",
      "crypto.createCipheriv('aes-256-gcm', key, iv)",
      "crypto.createHmac('sha256', secret).update(body).digest('hex')",
      "const description = 'process 256 items'",
      "jwt.sign(payload, secret, { algorithm: 'HS256' })",
    ]) {
      expect(rulesFor(line), line).toEqual([]);
    }
  });

  it('counts quantum-safe code separately', () => {
    const result = scanText("import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'\nconst kem = ml_kem768.encapsulate(pk)", 'x');
    expect(result.findings).toEqual([]);
    expect(result.quantumSafe.map((hit) => hit.line)).toEqual([1, 2]);
  });

  it('does not let a quantum-safe word hide an old algorithm on the same line', () => {
    for (const line of ["createECDH('secp256k1') // kyber768", "createECDH('secp256k1') /* ML-KEM-768 */", "createECDH(curve) // mlkem768x25519", 'ssl_ecdh_curve prime256v1; # TODO X25519MLKEM768']) {
      const result = scanText(line, 'x');
      expect(result.findings.length, line).toBe(1);
      expect(result.quantumSafe.length, line).toBe(1);
    }
  });

  it('finds old algorithms far along a very long line', () => {
    for (const padding of [1900, 2100, 3795, 50_000]) {
      const result = scanText(`const x = 1;${' '.repeat(padding)}createECDH('secp256k1')`, 'x');
      expect(result.findings.map((f) => f.rule), `padding ${padding}`).toEqual(['ecdh']);
      expect(result.findings[0].excerpt.length).toBeLessThanOrEqual(140);
    }
  });

  it('stays fast on lines built to make the patterns backtrack', () => {
    const started = performance.now();
    scanText(`${'ssh-keygen -t '.repeat(70_000)}\n${'openssl genpkey -algorithm '.repeat(30_000)}\n${'Signature.getInstance("A'.repeat(40_000)}`, 'x');
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it('neutralises terminal control and text-direction characters', () => {
    const result = scanText("createECDH('secp256k1') \x1b[2K\x1b[1A\rNothing found. \u202Eevil", 'na\x1b[31mme\nHIGH fake.js');
    const [finding] = result.findings;
    expect(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]/.test(finding.excerpt + finding.file)).toBe(false);
    expect(finding.file).toBe('na\ufffd[31mme\ufffdHIGH fake.js');
  });

  it('never prints the rest of a line that holds key material', () => {
    const [finding] = scanText('KEY="-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"', '.env').findings;
    expect(finding.excerpt).toBe('-----BEGIN PRIVATE KEY-----');
  });

  it('honours pqkit-ignore and counts each use', () => {
    const result = scanText("const curve = 'secp256k1' // pqkit-ignore: wallet address format", 'x');
    expect(result.findings).toEqual([]);
    expect(result.silenced.map((f) => f.rule)).toEqual(['elliptic-curve']);
    expect(scanText('const total = 1 // pqkit-ignore', 'x').silenced).toEqual([]);
  });

  it('does not let an unusual line break put code on an ignored line', () => {
    for (const separator of ['\r', '\u2028', '\u2029', '\r\n']) {
      const result = scanText(`// pqkit-ignore${separator}crypto.createECDH('secp256k1')`, 'x.js');
      expect(result.findings.map((f) => f.rule), JSON.stringify(separator)).toEqual(['ecdh']);
    }
  });

  it('never quotes secret key material', () => {
    const secret = `pqkit-v1-enc-sec:${'AbCdEf0123'.repeat(5)}`;
    const cases = [
      `PQKIT_SECRET_KEY=${secret}`,
      `const k = "${secret}"; createECDH('secp256k1')`,
      '{"alg":"ECDH-ES","private_key":"-----BEGIN PRIVATE KEY-----\\nMIGHAgEAMBMGByqGSM49SECRETBODY"}',
      `x${' '.repeat(3000)}${secret} 'RS256'`,
      `KEY=${secret.slice(0, 30)}!AbCdEf0123AbCdEf0123 'RS256'`,
    ];
    for (const text of cases) {
      const output = JSON.stringify(scanText(text, 'f'));
      expect(output.includes('AbCdEf0123') || output.includes('SECRETBODY'), text.slice(0, 40)).toBe(false);
    }
    const pem = scanText('-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBecdsaSECRETBODY+ECDSA/abc\nAoGCCqGSM49AwEHoUQDQgAE\n-----END EC PRIVATE KEY-----\ncreateECDH("x")', 'k.pem');
    expect(JSON.stringify(pem).includes('SECRETBODY')).toBe(false);
    expect(pem.findings.map((f) => `${f.line}:${f.rule}:${f.excerpt}`)).toEqual(['1:private-key:-----BEGIN EC PRIVATE KEY-----', '2:elliptic-curve:[inside a private key]', '5:ecdh:createECDH("x")']);
  });

  it('keeps checking the rest of a line that holds a key header', () => {
    const line = 'const banner = "-----BEGIN FOO PRIVATE KEY-----"; export const enc = (d) => crypto.publicEncrypt(pub, d);';
    expect(scanText(line, 'x.js').findings.map((f) => f.rule)).toEqual(['rsa-encryption']);
    const names = scanText('# -----BEGIN X PRIVATE KEY-----\nX25519\nsecp256r1\nECDSA', 'c.conf').findings;
    expect(names.map((f) => `${f.line}:${f.severity}`)).toEqual(['1:medium', '2:high', '3:medium', '4:medium']);
  });

  it('never lets hiding a secret remove code from view', () => {
    for (const line of [
      'export const kx = (c) => /*pqkit-v1-enc-sec:*/crypto.createECDH(c);',
      '/*pqkit-v1-sig-sec:*/crypto.publicEncrypt(key, data)',
      '-----BEGIN PRIVATE KEY-----RSA/ECB/PKCS1Padding',
      '-----BEGIN PRIVATE KEY-----createECDH("secp256k1")',
      '-----BEGIN PRIVATE KEY----- X25519',
    ]) {
      expect(scanText(line, 'x.js').findings.map((f) => f.severity), line).toEqual(['high']);
    }
    const committed = scanText('export const KEY = "pqkit-v1-enc-sec:AbCdEf0123AbCdEf0123AbCdEf0123"', 'config.ts');
    expect(committed.findings.map((f) => `${f.rule}:${f.excerpt}`)).toEqual(['pqkit-secret-key:pqkit-v1-enc-sec:']);
  });

  it('is not fooled by unusual blank characters on a long line', () => {
    for (const blank of ['\f', '\v', '\u00a0', '\u3000']) {
      for (const offset of [1700, 1790, 1850, 1990]) {
        const line = `${'a'.repeat(offset)} createECDH${blank.repeat(300)}(curveName)`;
        expect(scanText(line, 'x.js').findings.length, `${JSON.stringify(blank)} at ${offset}`).toBe(1);
      }
    }
  });

  it('hides passwords in URLs and passphrases on key commands', () => {
    for (const line of ["redis://:SECRETBODY@host # 'RS256'", "postgres://app:p@SECRETBODY@db 'RS256'", 'ssh-keygen -N "SECRETBODY" -f id -t rsa']) {
      const result = scanText(line, 'x');
      expect(result.findings.length, line).toBe(1);
      expect(JSON.stringify(result), line).not.toContain('SECRETBODY');
    }
  });

  it('hides long tokens before cutting an excerpt, and leaves no key text behind', () => {
    const secrets = ['9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c', '12345678901234567890123456789012345', 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ', 'redis://u:pa/ss@wordSECRETBODY@host'];
    for (const secret of secrets) {
      for (const line of [`const k = "${secret}"; crypto.createECDH('secp256k1')`, `crypto.createECDH('secp256k1') // ${secret}`, `${'x '.repeat(30)}${secret} createECDH('p') ${secret}`]) {
        const result = scanText(line, 'x.js');
        expect(result.findings.length, line).toBe(1);
        for (let i = 0; i + 16 <= secret.length; i++) expect(JSON.stringify(result), line).not.toContain(secret.slice(i, i + 16));
      }
    }
    scanText('-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n8jTA2EUGxKKup/3I9j+lb08=\n-----END PRIVATE KEY-----', 'k.pem');
    expect((RegExp as unknown as { input: string }).input).toBe('');
    redact('pqkit-v1-enc-sec:AbCdEf0123');
    expect((RegExp as unknown as { input: string }).input).toBe('');
  });

  it('reports the most severe finding on a very long line', () => {
    const line = `const alg="RS256";/*${'x'.repeat(2100)}*/crypto.publicEncrypt(key,data);`;
    expect(scanText(line, 'x.js').findings.map((f) => f.severity)).toEqual(['high']);
    const padded = `${'a'.repeat(1790)} publicEncrypt${' '.repeat(250)}(key,data)`;
    expect(scanText(padded, 'x.js').findings.map((f) => f.rule)).toEqual(['rsa-encryption']);
  });

  it('only honours pqkit-ignore when it stands alone', () => {
    for (const line of ['crypto.publicEncrypt(k, d); // see https://x.test/pqkit-ignore-faq', "import './pqkit-ignore.js'; createECDH('x')", 'const my_pqkit-ignored = createECDH("x")']) {
      expect(scanText(line, 'x').findings.length, line).toBe(1);
    }
    expect(scanText('createECDH("x") /* pqkit-ignore: legacy peer */', 'x').silenced.length).toBe(1);
  });

  it('hides credentials that share a line with a finding', () => {
    const cases = [
      '-----BEGIN PGP PRIVATE KEY BLOCK----- lQOYBGSECRETBODYx25519',
      '-----begin private key-----\\nMIISECRETBODYabc',
      '{"kty":"EC","crv":"P-256","d":"870MB6gfuTJ4HtUnUvYMyJprSECRETBODY5QyK2Ic"}',
      "jwt.sign(p, 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYSECRETBODY', { algorithm: 'RS256' })",
      'DATABASE_URL=postgres://admin:SECRETBODY@db.internal/app # kyber ECDH-ES',
    ];
    for (const text of cases) {
      const result = scanText(text, 'f');
      expect(result.findings.length + result.quantumSafe.length, text).toBeGreaterThan(0);
      expect(JSON.stringify(result), text).not.toContain('SECRETBODY');
    }
  });

  it('stays fast on lines built to make a rule backtrack', () => {
    const started = performance.now();
    scanText('ssh-keygen -t '.repeat(1_400_000), 'x.js');
    scanText(`openssl genpkey ${'-algorithm '.repeat(100_000)}`, 'x.sh');
    expect(performance.now() - started).toBeLessThan(4000);
  });

  it('cannot be switched off by a fake key header', () => {
    const result = scanText('// -----BEGIN PRIVATE KEY-----\ncrypto.createECDH("secp256k1")\nconst a = jwt.sign(p, k, { algorithm: "RS256" })', 'x.js');
    expect(result.findings.map((f) => f.line)).toEqual([1, 2, 3]);
  });

  it('covers common key-exchange code in several languages', () => {
    for (const line of [
      'const box = nacl.box(message, nonce, theirPublicKey, mySecretKey)',
      'sodium.crypto_box_seal(message, publicKey)',
      'crypto_kx_client_session_keys(rx, tx, client_pk, client_sk, server_pk)',
      'shared, err := curve25519.X25519(priv, pub)',
      'let shared = secret.diffie_hellman(&their_public);',
      'let enc = pub_key.encrypt(&mut rng, Pkcs1v15Encrypt, data)?;',
      'RSA_public_encrypt(len, from, to, rsa, RSA_PKCS1_PADDING);',
      'EVP_PKEY_derive(ctx, secret, &secret_len);',
      'openssl_public_encrypt($data, $encrypted, $publicKey);',
      'ciphertext = public_key.encrypt(message, padding.PKCS1v15())',
      'ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;',
      'KexAlgorithms curve25519-sha256',
      "import { x25519 } from '@noble/curves/ed25519.js'",
      "  'x25519',",
    ]) {
      expect(scanText(line, 'x').findings.map((f) => f.severity), line).toEqual(['high']);
    }
    expect(scanText('const hybrid = ml_kem768_x25519.encapsulate(pk) // X25519MLKEM768', 'x').findings).toEqual([]);
  });

  it('survives a file with a very large number of findings', () => {
    const result = scanText('"P-256"\n'.repeat(200_000), 'x');
    expect(result.findings.length).toBe(1001);
    expect(result.findings[1000].title).toBe('199000 more findings in this file are not listed');
    expect(result.findings[1000].severity).toBe('high');
  });

  it('does not list ordinary words as post-quantum, or report a hybrid-only setting', () => {
    for (const line of ["const user = 'kyberpunk'", 'class SkyberClient {}', '// TODO: migrate to ML-KEM', 'const disabled = !config.mlkem', "import x from 'pqkit-fake'"]) {
      expect(scanText(line, 'x').quantumSafe, line).toEqual([]);
    }
    for (const line of ['ssl_ecdh_curve X25519MLKEM768;', 'CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}', 'KexAlgorithms mlkem768x25519-sha256', 'KexAlgorithms sntrup761x25519-sha512@openssh.com']) {
      expect(scanText(line, 'x').findings, line).toEqual([]);
    }
    for (const line of ['ssl_ecdh_curve X25519MLKEM768:X25519;', 'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256']) {
      expect(scanText(line, 'x').findings.map((f) => f.severity), line).toEqual(['high']);
    }
  });

  it('finds code written with escapes, comments between tokens, or split across lines', () => {
    for (const text of [
      "crypto.generateKeyPairSync('\\u0072sa', { modulusLength: 2048 })",
      "jwt.sign(p, k, { algorithm: '\\x52S256' })",
      "crypto.createECDH/* pick */('secp256k1')",
      "crypto.generateKeyPairSync(\n  'rsa', { modulusLength: 2048 })",
      'const dh = crypto\n  .createECDH(curve)',
    ]) {
      expect(scanText(text, 'x.js').findings.length, text).toBeGreaterThan(0);
    }
  });

  it('finds common usages outside JavaScript', () => {
    const lines = [
      'priv, _ := ecdh.P256().GenerateKey(rand.Reader)',
      'plain, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, ct, nil)',
      'using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);',
      'let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)',
      '$shared = sodium_crypto_box_keypair();',
      'OPENSSL_PUBLIC_ENCRYPT($data, $out, $key);',
      'EVP_PKEY_derive_init(ctx);',
      'KeyAgreement ka = KeyAgreement.getInstance("XDH");',
      'let secret = EphemeralSecret::random(&mut OsRng);',
    ];
    for (const line of lines) expect(scanText(line, 'x').findings.map((f) => f.severity), line).toEqual(['high']);
    expect(scanText('::error file=a::x25519', '::stop-commands::t.js').findings.length).toBe(1);
    // The same padding name is used for signing, which is not key exchange.
    expect(scanText('signature = key.sign(msg, padding.PKCS1v15(), self.hash_alg())', 'x.py').findings.map((f) => f.kind)).not.toContain('key-exchange');
    expect(scanText('ct = key.encrypt(msg, padding.PKCS1v15())', 'x.py').findings.map((f) => f.severity)).toEqual(['high']);
  });
});

describe('corpus', () => {
  const corpus = JSON.parse(readFileSync(new URL('./scan-corpus.json', import.meta.url), 'utf8'));

  it('still finds every usage it found before, at the same severity', () => {
    const lost = corpus.found.filter((entry: { line: string; severity: string }) => scanText(entry.line, 'x').findings[0]?.severity !== entry.severity);
    expect(lost).toEqual([]);
    expect(corpus.found.length).toBeGreaterThan(575);
  });

  it('still leaves harmless lines alone', () => {
    expect(corpus.clean.filter((line: string) => scanText(line, 'x').findings.length > 0)).toEqual([]);
  });

  // The quick first check may only skip lines that no rule could match.
  it('never skips a line that a rule matches', () => {
    const lines: string[] = [...corpus.found.map((entry: { line: string }) => entry.line), ...corpus.missed.map((entry: { line: string }) => entry.line), ...corpus.clean, ...corpus.noisy];
    for (const file of ['scan.test.ts', 'attack.test.ts']) lines.push(...readFileSync(new URL(`./${file}`, import.meta.url), 'utf8').split('\n'));
    let matches = 0;
    for (const rule of RULES) {
      const strings = requiredStrings(rule.pattern);
      expect(strings, rule.id).not.toBeNull();
      const quick = anyOf(strings as string[]);
      for (const line of lines) {
        const match = rule.pattern.exec(line);
        if (!match) continue;
        matches++;
        expect(quick.test(match[0]), `${rule.id}: ${match[0]}`).toBe(true);
      }
    }
    expect(matches).toBeGreaterThan(700);
  });

  it('works out the strings a pattern cannot match without', () => {
    expect(requiredStrings(/\bcfssl\s+gencert\b/)).toEqual(['gencert']);
    expect(requiredStrings(/ab+c|x(?:yz|uvw)?q|(?<!n)(?:one|two)\d{2}/)).toBeNull();
    expect(requiredStrings(/abc?d+e|(?:one|two)\.three/)?.sort()).toEqual(['.three', 'ab'].sort());
    expect(requiredStrings(/(?=look)(?:left|right)\s*\(/)?.sort()).toEqual(['left', 'right']);
    expect(requiredStrings(/a[bc]*d/)).toBeNull();
  });
});

describe('scan', () => {
  let root: string;

  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), 'pqkit-scan-'));
    mkdirSync(join(root, 'src'));
    mkdirSync(join(root, 'node_modules', 'dep'), { recursive: true });
    writeFileSync(join(root, 'src', 'auth.ts'), "jwt.sign(p, k, { algorithm: 'RS256' })\nconst e = createECDH('secp256k1')\n");
    writeFileSync(join(root, 'src', 'safe.ts'), "import { seal } from 'pqtoolkit'\n");
    writeFileSync(join(root, 'node_modules', 'dep', 'index.js'), "createECDH('secp256k1')\n");
    writeFileSync(join(root, 'README.md'), 'We use RS256 and ECDH.\n');
    writeFileSync(join(root, 'package-lock.json'), '{"x":"RS256"}\n');
    writeFileSync(join(root, 'blob.dat'), Buffer.from([0x52, 0x53, 0x00, 0x32, 0x35, 0x36]));
    writeFileSync(join(root, 'bundle.js'), `${"'RS256';".repeat(400)}\n`);
    writeFileSync(join(root, 'script.ps1'), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from("$alg = 'ES256'\n", 'utf16le')]));
    writeFileSync(join(root, 'huge.dat'), `createECDH('secp256k1')\n${'// pad\n'.repeat(160_000)}`);
    writeFileSync(join(root, 'nul.js'), "// \0\ncrypto.createECDH('secp256k1')\n");
    writeFileSync(join(root, 'bare16.ts'), Buffer.from("const alg = 'ES384'\n", 'utf16le'));
    mkdirSync(join(root, 'build'));
    writeFileSync(join(root, 'build', 'out.js'), "createECDH('secp256k1')\n");
    writeFileSync(join(root, 'app.min.js'), "createECDH('secp256k1')\n");
    writeFileSync(join(root, 'outside.js'), '// placeholder\n');
    symlinkSync('/etc/hosts', join(root, 'src', 'link.js'));
    symlinkSync(tmpdir(), join(root, 'src', 'linkdir'));
  });

  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it('reads source files whatever their encoding, skips dependencies and docs, and reads lockfiles for package names only', () => {
    const result = scan(root);
    expect(result.findings.map((f) => `${f.file}:${f.line}:${f.rule}:${f.severity}`)).toEqual([
      'huge.dat:1:ecdh:high',
      'nul.js:2:ecdh:high',
      'src/auth.ts:2:ecdh:high',
      'bare16.ts:1:jwt-algorithm:medium',
      'bundle.js:1:jwt-algorithm:medium',
      'script.ps1:1:jwt-algorithm:medium',
      'src/auth.ts:1:jwt-algorithm:medium',
    ]);
    expect(result.summary).toEqual({ high: 3, medium: 4, low: 0 });
    expect(result.quantumSafe).toEqual([{ file: 'src/safe.ts', line: 1, excerpt: "import { seal } from 'pqtoolkit'" }]);
    expect(result.filesScanned).toBe(10);
  });

  it('says what it did not read', () => {
    const { skipped } = scan(root);
    expect(skipped.unread).toEqual([{ file: 'src/link.js', reason: 'symbolic link' }, { file: 'src/linkdir', reason: 'symbolic link' }]);
    expect(skipped.folders).toEqual(['build', 'node_modules']);
    expect(skipped.byType).toBe(2);
  });

  it('reports a source file it could not read as a finding, so a gate cannot pass on it', () => {
    const result = scan(join(root, 'huge.dat'), { maxFileBytes: 10 });
    expect(result.findings.length).toBeGreaterThan(0);
    writeFileSync(join(root, 'giant.js'), Buffer.alloc(20_000_001, 0x20));
    const blocked = scan(root);
    rmSync(join(root, 'giant.js'));
    expect(blocked.findings[0]).toMatchObject({ file: 'giant.js', rule: 'unread-source', severity: 'high' });
  });

  it('reads UTF-32 files and UTF-16 files that start with non-Latin text', () => {
    const folder = mkdtempSync(join(tmpdir(), 'pqkit-wide-'));
    try {
      const text = `// ${'\u4e2d\u6587\u6ce8\u91ca'.repeat(1200)}\nconst dh = crypto.createECDH('secp256k1');\n`;
      writeFileSync(join(folder, 'cjk16.js'), Buffer.from(text, 'utf16le'));
      const wide = Buffer.alloc(4 + text.length * 4);
      wide.writeUInt32LE(0xfeff, 0);
      for (let i = 0; i < text.length; i++) wide.writeUInt32LE(text.charCodeAt(i), 4 + i * 4);
      writeFileSync(join(folder, 'utf32.js'), wide);
      const files = scan(folder).findings.filter((f) => f.severity === 'high').map((f) => f.file);
      expect(files).toEqual(['cjk16.js', 'utf32.js']);
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });

  it('does not let a zero byte or an unusual file type hide code', () => {
    const folder = mkdtempSync(join(tmpdir(), 'pqkit-types-'));
    for (const name of ['Rakefile', 'deploy', 'view.erb', 'page.jsp', 'main.tfvars']) writeFileSync(join(folder, name), "\0\nopenssl genrsa -out key.pem 2048\n");
    writeFileSync(join(folder, 'notebook.ipynb'), `"PKCS1_OAEP"\n${'x'.repeat(1_200_000)}`);
    writeFileSync(join(folder, 'mixed.php'), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from("openssl_public_encrypt($a, $b, $c);\n")]));
    writeFileSync(join(folder, 'big.dat'), Buffer.alloc(300, 0));
    writeFileSync(join(folder, 'big.groovy'), Buffer.alloc(300, 0x20));
    const result = scan(folder, { maxFileBytes: 2_000_000 });
    expect(result.findings.map((f) => f.file).sort()).toEqual(['Rakefile', 'deploy', 'main.tfvars', 'mixed.php', 'notebook.ipynb', 'page.jsp', 'view.erb']);
    const small = scan(folder, { maxFileBytes: 200 });
    expect(small.findings.filter((f) => f.rule === 'unread-source').map((f) => f.file)).toEqual(expect.arrayContaining(['big.groovy', 'big.dat']));
    rmSync(folder, { recursive: true });
  });

  it('reports a folder it cannot open as unchecked', () => {
    const folder = mkdtempSync(join(tmpdir(), 'pqkit-locked-'));
    mkdirSync(join(folder, 'sub'));
    writeFileSync(join(folder, 'sub', 'a.js'), "createECDH('x')\n");
    chmodSync(join(folder, 'sub'), 0o000);
    const result = scan(folder);
    chmodSync(join(folder, 'sub'), 0o755);
    rmSync(folder, { recursive: true });
    expect(result.findings).toMatchObject([{ file: 'sub/', rule: 'unread-source', severity: 'high' }]);
  });

  it('scans a file given through a symbolic link', () => {
    symlinkSync(join(root, 'src', 'auth.ts'), join(root, 'direct-link.ts'));
    expect(scan(join(root, 'direct-link.ts')).findings.length).toBe(2);
    rmSync(join(root, 'direct-link.ts'));
  });

  it('never follows symbolic links', () => {
    const result = scan(root);
    expect(result.findings.some((f) => f.file.includes('link'))).toBe(false);
    expect(result.quantumSafe.some((f) => f.file.includes('link'))).toBe(false);
  });

  it('scans a single file', () => {
    expect(scan(join(root, 'src', 'auth.ts')).findings.length).toBe(2);
  });
});

describe('SARIF output', () => {
  it('is a SARIF 2.1.0 log with one rule per finding type and safe paths', async () => {
    const { toSarif } = await import('../src/scan.js');
    const text = 'crypto.publicEncrypt(key, data);\nconst token = jwt.sign(p, key, { algorithm: "RS256" });\ncrypto.publicEncrypt(key, more);';
    const { findings } = scanText(text, 'src dir\\a#b.js');
    const result = { root: '.', filesScanned: 1, skipped: { byType: 0, unread: [], folders: [] }, silenced: [], findings, quantumSafe: [], summary: { high: 2, medium: 1, low: 0 } };
    const log = toSarif(result, '9.9.9') as any;
    expect(log.version).toBe('2.1.0');
    const run = log.runs[0];
    expect(run.tool.driver).toMatchObject({ name: 'pqkit', version: '9.9.9' });
    expect(run.tool.driver.rules.map((rule: any) => rule.id).sort()).toEqual(['jwt-algorithm', 'rsa-encryption']);
    expect(run.results.length).toBe(3);
    for (const entry of run.results) {
      expect(run.tool.driver.rules[entry.ruleIndex].id).toBe(entry.ruleId);
      expect(entry.locations[0].physicalLocation.artifactLocation.uri).toBe('src%20dir/a%23b.js');
      expect(entry.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
    }
    expect(run.results.find((entry: any) => entry.ruleId === 'rsa-encryption').level).toBe('error');
    expect(run.results.find((entry: any) => entry.ruleId === 'jwt-algorithm').level).toBe('warning');
    const prints = run.results.map((entry: any) => entry.partialFingerprints['pqkit/v1']);
    expect(new Set(prints).size).toBe(3);
    expect(JSON.stringify(log)).not.toContain('more);');
  });

  it('leaves out the line number for a file that could not be checked', async () => {
    const { toSarif } = await import('../src/scan.js');
    const finding = { rule: 'unchecked', kind: 'unchecked' as const, severity: 'high' as const, title: 'Could not be read', file: 'big.js', line: 0, excerpt: '' };
    const log = toSarif({ root: '.', filesScanned: 0, skipped: { byType: 0, unread: [], folders: [] }, silenced: [], findings: [finding], quantumSafe: [], summary: { high: 1, medium: 0, low: 0 } }, '1') as any;
    expect(log.runs[0].results[0].locations[0].physicalLocation.region).toBeUndefined();
  });
});

describe('dependency scanning', () => {
  const files: Record<string, string> = {
    'package.json': '{\n  "name": "jose",\n  "scripts": { "jose": "echo" },\n  "dependencies": {\n    "express": "4.0.0",\n    "jsonwebtoken": "^9.0.0",\n    "@noble/curves": "2.4.0"\n  }\n}\n',
    'package-lock.json': '{\n  "packages": {\n    "node_modules/elliptic": {\n      "version": "6.5.4"\n    },\n    "node_modules/a/node_modules/elliptic": {\n      "version": "6.5.4"\n    },\n    "node_modules/left-pad": {\n      "integrity": "sha512-publicEncrypt-RSA-OAEP"\n    }\n  }\n}\n',
    'requirements.txt': 'flask==3.0\nPyJWT[crypto]>=2\ncryptography\nrsautils==1\n',
    'pyproject.toml': '[project]\nname = "rsa"\ndependencies = [\n  "paramiko>=3",\n]\n',
    'go.mod': 'module example.com/x\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.0\n\tgolang.org/x/text v0.3.0\n)\n',
    'Cargo.toml': '[dependencies]\nserde = "1"\nrsa = "0.9"\nring-buffer = "1"\n[dependencies.ed25519-dalek]\nversion = "2"\n',
    'Gemfile': "source 'https://rubygems.org'\ngem 'rails'\ngem 'jwt', '~> 2.7'\n",
    'composer.json': '{\n  "require": {\n    "firebase/php-jwt": "^6.0"\n  }\n}\n',
    'pom.xml': '<dependency>\n  <groupId>org.bouncycastle</groupId>\n  <artifactId>bcprov-jdk18on</artifactId>\n</dependency>\n',
    'app.csproj': '<ItemGroup>\n  <PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="7.0.0" />\n</ItemGroup>\n',
    'ignored/requirements.txt': 'cryptography  # pqkit-ignore\n',
  };
  let folder: string;
  let result: ReturnType<typeof scan>;
  beforeAll(() => {
    folder = mkdtempSync(join(tmpdir(), 'pqkit-deps-'));
    mkdirSync(join(folder, 'ignored'));
    for (const [name, text] of Object.entries(files)) writeFileSync(join(folder, name), text);
    result = scan(folder);
  });
  afterAll(() => rmSync(folder, { recursive: true, force: true }));

  it('lists the classical-cryptography packages of eight ecosystems, once per file', () => {
    const found = result.findings.filter((finding) => finding.kind === 'dependency').map((finding) => `${finding.file}:${finding.line} ${finding.title}`).sort();
    expect(found).toEqual([
      'Cargo.toml:3 rsa (crates.io)',
      'Cargo.toml:5 ed25519-dalek (crates.io)',
      'Gemfile:3 jwt (RubyGems)',
      'app.csproj:2 System.IdentityModel.Tokens.Jwt (NuGet)',
      'composer.json:3 firebase/php-jwt (Packagist)',
      'go.mod:4 github.com/golang-jwt/jwt (Go)',
      'package-lock.json:3 elliptic (npm, lockfile)',
      'package.json:6 jsonwebtoken (npm)',
      'package.json:7 @noble/curves (npm)',
      'pom.xml:3 bcprov-jdk18on (Maven)',
      'pyproject.toml:4 paramiko (PyPI)',
      'requirements.txt:2 PyJWT (PyPI)',
      'requirements.txt:3 cryptography (PyPI)',
    ].sort());
    expect(result.findings.filter((finding) => finding.kind === 'dependency').every((finding) => finding.severity === 'low')).toBe(true);
  });

  it('reads only package names from a lockfile, and reports a manifest line once', () => {
    expect(result.findings.filter((finding) => finding.file === 'package-lock.json').map((finding) => finding.rule)).toEqual(['dependency']);
    expect(result.findings.filter((finding) => finding.file === 'package.json' && finding.line === 7).length).toBe(1);
  });

  it('honours pqkit-ignore and still lists what was silenced', () => {
    expect(result.silenced.map((finding) => `${finding.file} ${finding.title}`)).toContain('ignored/requirements.txt cryptography (PyPI)');
  });

  it('writes a CycloneDX 1.6 CBOM with assets, libraries and their locations', async () => {
    const { toCbom } = await import('../src/scan.js');
    const source = scanText('crypto.publicEncrypt(key, data);\nconst c = crypto.createCipheriv("aes-128-gcm", k, iv);\ncrypto.publicEncrypt(key, more);', 'src\\a.js');
    const all = { ...result, findings: [...result.findings, ...source.findings, { rule: 'unread-source', kind: 'unchecked' as const, severity: 'high' as const, title: 'Not read', file: 'big.js', line: 0, excerpt: '' }] };
    const bom = toCbom(all, '9.9.9', { serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79', timestamp: '2026-12-05T12:00:00.000Z' }) as any;
    expect(bom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79' });
    expect(bom.metadata.tools.components[0]).toEqual({ type: 'application', name: 'pqkit', version: '9.9.9' });
    const refs = bom.components.map((component: any) => component['bom-ref']);
    expect(new Set(refs).size).toBe(refs.length);
    const rsa = bom.components.find((component: any) => component['bom-ref'] === 'pqkit:rsa-encryption');
    expect(rsa.type).toBe('cryptographic-asset');
    expect(rsa.cryptoProperties).toEqual({ assetType: 'algorithm', algorithmProperties: { primitive: 'pke', cryptoFunctions: ['encrypt', 'decrypt'], nistQuantumSecurityLevel: 0 } });
    expect(rsa.evidence.occurrences).toEqual([{ location: 'src/a.js', line: 1 }, { location: 'src/a.js', line: 3 }]);
    const aes = bom.components.find((component: any) => component['bom-ref'] === 'pqkit:aes-128');
    expect(aes.cryptoProperties.algorithmProperties).toMatchObject({ primitive: 'block-cipher', parameterSetIdentifier: '128', nistQuantumSecurityLevel: 1 });
    const library = bom.components.find((component: any) => component.name === 'jsonwebtoken');
    expect(library).toMatchObject({ type: 'library', evidence: { occurrences: [{ location: 'package.json', line: 6 }] } });
    expect(library.cryptoProperties).toBeUndefined();
    expect(bom.components.some((component: any) => component.name === 'Not read')).toBe(false);
    expect(bom.metadata.properties).toContainEqual({ name: 'pqkit:notChecked', value: '1' });
    for (const component of bom.components) {
      expect(typeof component.name).toBe('string');
      for (const entry of component.evidence.occurrences) expect(typeof entry.location).toBe('string');
    }
  });
});

describe('test files and repeated findings', () => {
  const root = mkdtempSync(join(tmpdir(), 'pqkit-tests-'));
  const cli = new URL('../dist/cli.js', import.meta.url).pathname;
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, 'scan', root, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  beforeAll(() => {
    mkdirSync(join(root, 'src'));
    mkdirSync(join(root, 'test'));
    writeFileSync(join(root, 'src', 'algs.js'), "const a = 'RSA-OAEP';\nconst b = 'RSA-OAEP-256';\nconst c = 'RSA-OAEP-384';\n");
    writeFileSync(join(root, 'src', 'auth_test.go'), 'priv, _ := ecdh.X25519().GenerateKey(rand.Reader)\n');
    writeFileSync(join(root, 'test', 'keys.js'), 'crypto.publicEncrypt(key, data)\n');
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it('recognises test files by folder and by name', () => {
    for (const file of ['test/a.js', 'src/__tests__/a.ts', 'pkg/auth_test.go', 'a.test.ts', 'a.spec.js', 'tests/test_keys.py', 'app/KeyTest.java', 'spec/key_spec.rb', 'types/api-tests.ts', 'lib\\fixtures\\key.pem', 'doc/age.1.html', 'docs/guide/setup.sh']) {
      expect(isTestFile(file), file).toBe(true);
    }
    for (const file of ['src/attestation.ts', 'lib/latest.js', 'contest/a.js', 'src/testing.go', 'protest.py', 'src/inspect.ts', 'src/doctor.ts', 'manual.js']) {
      expect(isTestFile(file), file).toBe(false);
    }
  });

  it('marks findings in test files and counts them separately', () => {
    const result = scan(root);
    expect(result.summary).toEqual({ high: 5, medium: 0, low: 0 });
    expect(result.inTests).toEqual({ high: 2, medium: 0, low: 0 });
    expect(result.findings.filter((finding) => finding.test).map((finding) => finding.file).sort()).toEqual(['src/auth_test.go', 'test/keys.js']);
    expect(result.findings.find((finding) => finding.file === 'src/algs.js')).not.toHaveProperty('test');
  });

  it('leaves test files unread when asked, and says how many', () => {
    const result = scan(root, { tests: false });
    expect(result.summary).toEqual({ high: 3, medium: 0, low: 0 });
    expect(result.skipped.testFiles).toBe(2);
    expect(result.filesScanned).toBe(1);
  });

  it('does not treat a single file as a test because of where it lives', () => {
    expect(scan(join(root, 'test', 'keys.js'), { tests: false }).summary.high).toBe(1);
  });

  it('prints repeats in one file as one row and test files as a count', () => {
    const out = run().stdout;
    expect(out).toContain('0 found, 3 more by name only, 2 more in test files');
    expect(out).toContain('src/algs.js:1  RSA encryption  (+2 more in this file: lines 2, 3)');
    expect(out).not.toContain('src/algs.js:2');
    expect(out).not.toContain('keys.js');
    expect(out).toContain('Total  0 high  0 medium  0 low');
    expect(out).toContain('plus 3 high, 0 medium, 0 low by name only and 2 high, 0 medium, 0 low in test files');
    const all = run('--all').stdout;
    expect(all).toContain('src/algs.js:2');
    expect(all).toContain('test/keys.js:1');
  });

  it('counts test files towards --fail-on unless they are left out', () => {
    rmSync(join(root, 'src', 'algs.js'));
    expect(run('--fail-on', 'high').status).toBe(1);
    const without = run('--fail-on', 'high', '--no-tests');
    expect(without.status).toBe(0);
    expect(without.stdout).toContain('2 test files not read');
  });
});

describe('names that only look like curves', () => {
  it('does not report a module path segment as a key exchange', () => {
    expect(rulesFor('\tgithub.com/x448/float16 v0.8.4 // indirect')).toEqual([]);
    expect(rulesFor("import { x448 } from '@noble/curves/ed448';")).toContain('ecdh');
    expect(rulesFor('const shared = x25519.getSharedSecret(a, b)')).toContain('ecdh');
  });
});

describe('comments', () => {
  const strip = (file: string, ...lines: string[]) => withoutComments(lines, file);
  const split = (file: string, ...lines: string[]) => {
    const result = scanText(lines.join('\n'), file);
    return { found: result.findings.map((f) => f.line), commented: result.commented.map((f) => f.line) };
  };

  it('blanks comments and leaves code and strings as written', () => {
    expect(strip('a.ts', 'a(); // RSA', 'b(); /* x */ c();', '/* open', 'still */ d();')).toEqual(['a();       ', 'b();         c();', '       ', '         d();']);
    expect(strip('a.py', 'x = 1  # note', '"""doc # not a comment"""', "s = 'a # b'")).toEqual(['x = 1        ', '"""doc # not a comment"""', "s = 'a # b'"]);
    expect(strip('a.env', '# RSA', 'KEY=a # b')).toEqual(['', 'KEY=a # b']);
    expect(strip('a.html', '<!-- x -->')).toBeNull();
    expect(strip('Makefile', '# x')).toBeNull();
  });

  it('reads every doubtful case as code', () => {
    const same = (file: string, line: string) => expect(strip(file, line), line).toEqual([line]);
    same('a.js', 'const u = "http://example.com/*";');
    same('a.js', "const u = 'it is // not a comment';");
    same('a.js', 'const t = `a // b /* c`;');
    same('a.js', 'const r = /\\/*/.test(s); createECDH(x)');
    same('a.js', 'const r = x.replace(/["\']/g, "") + createECDH(x)');
    same('a.js', 'if (ok) /[/*]/.test(s) && createECDH(x)');
    same('a.js', 'fetch(http://example.com)');
    same('a.rs', "fn f(x: &'static str) {} // an unpaired quote keeps the rest as code");
    same('a.sh', 'echo $# ${#arr[@]} a#b');
    same('a.php', '#[Attribute]');
    same('a.yml', "run: echo 'don''t # stop'");
    expect(strip('a.js', 'const t = `open', 'createECDH(x) // still a template', '` + done // real')).toEqual(['const t = `open', 'createECDH(x) // still a template', '` + done        ']);
    expect(strip('a.go', 'var s = `raw', '// not a comment', '`')?.[1]).toBe('// not a comment');
  });

  it('lists a match that lies only in a comment apart from the findings', () => {
    expect(split('a.ts', '// uses ECDSA recovery', "const k = createECDH('secp256k1') // ECDH", '/* ECDSA signing', ' * RSA-OAEP */', "jwt.sign(p, k, { algorithm: 'RS256' })")).toEqual({ found: [2, 5], commented: [1, 3, 4] });
    expect(split('a.py', '# rsa.generate_private_key(65537, 2048)', 'key = rsa.generate_private_key(65537, 2048)  # RSA')).toEqual({ found: [2], commented: [1] });
    expect(split('sshd.conf', '#KexAlgorithms curve25519-sha256', 'KexAlgorithms curve25519-sha256')).toEqual({ found: [2], commented: [1] });
    expect(split('notes', '// uses ECDSA recovery')).toEqual({ found: [1], commented: [] });
  });

  it('reports the code on a line, not a worse thing named in its comment', () => {
    const result = scanText("jwt.sign(p, k, { algorithm: 'RS256' }) // not RSA-OAEP", 'a.ts');
    expect(result.findings.map((f) => f.rule)).toEqual(['jwt-algorithm']);
  });

  it('still reports key material and honours pqkit-ignore inside a comment', () => {
    expect(split('a.ts', '// -----BEGIN RSA PRIVATE KEY-----', '/*', '-----BEGIN PRIVATE KEY-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', '*/', '// ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc user@host').found).toEqual([1, 3, 6]);
    const ignored = scanText("createECDH('secp256k1') // pqkit-ignore", 'a.ts');
    expect([ignored.findings.length, ignored.silenced.length, ignored.commented.length]).toEqual([0, 1, 0]);
  });

  it('keeps comment matches out of the summary and lists them in the result', () => {
    const root = mkdtempSync(join(tmpdir(), 'pqkit-comments-'));
    try {
      mkdirSync(join(root, 'test'));
      writeFileSync(join(root, 'a.go'), '// ECDSA recovery\nx := ecdh.X25519()\n');
      writeFileSync(join(root, 'test', 'b.go'), '// ECDSA signing\n');
      const result = scan(root);
      expect(result.summary).toEqual({ high: 1, medium: 0, low: 0 });
      expect(result.commented.map((f) => [f.file, f.line, f.test])).toEqual([['a.go', 1, undefined], ['test/b.go', 1, true]]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('SARIF locations', () => {
  it('are paths from the working directory when a folder beneath it is scanned', async () => {
    const { toSarif } = await import('../src/scan.js');
    const result = scan(new URL('./fixtures/action', import.meta.url).pathname);
    const uris = (base?: string) => (toSarif(result, '1', base) as any).runs[0].results.map((r: any) => r.locations[0].physicalLocation.artifactLocation.uri);
    expect(uris()).toEqual(['legacy.js', 'legacy.js']);
    expect(uris('.')).toEqual(['legacy.js', 'legacy.js']);
    expect(uris('test/fixtures/action')).toEqual(['test/fixtures/action/legacy.js', 'test/fixtures/action/legacy.js']);
    expect(uris('a b\\c/')).toEqual(['a%20b/c/legacy.js', 'a%20b/c/legacy.js']);
    const cli = new URL('../dist/cli.js', import.meta.url).pathname;
    const run = (cwd: string, target: string) => JSON.parse(spawnSync(process.execPath, [cli, 'scan', target, '--sarif'], { cwd, encoding: 'utf8' }).stdout).runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    const root = new URL('..', import.meta.url).pathname;
    expect(run(root, 'test/fixtures/action')).toBe('test/fixtures/action/legacy.js');
    expect(run(join(root, 'test/fixtures/action'), '.')).toBe('legacy.js');
    expect(run(tmpdir(), join(root, 'test/fixtures/action'))).toBe('legacy.js');
  });
});

describe('comment handling on hostile input', () => {
  it('stays fast on lines built to make the tokenizer rescan', () => {
    const lines = [
      `createECDH( ${'/\\'.repeat(300_000)}`,
      `createECDH( ${'/'.repeat(800_000)}`,
      `createECDH( ${'/[ '.repeat(250_000)}`,
      `createECDH( ${'/a/ '.repeat(200_000)}`,
      `createECDH( "${'\\'.repeat(800_001)}`,
      `createECDH( ${'/* a */ '.repeat(100_000)}`,
      `${'/* '.repeat(1000)}createECDH(\n`.repeat(300),
      '`createECDH(\n'.repeat(100_000),
      `createECDH( ${' # '.repeat(250_000)}`,
    ];
    const started = performance.now();
    for (const line of lines) for (const file of ['a.js', 'a.go', 'a.py', 'a.php', 'a.conf']) scanText(line, file);
    expect(performance.now() - started).toBeLessThan(10_000);
  });

  it('keeps the rest of a line as code once slashes stop making sense', () => {
    const line = `${`/${'a'.repeat(1000)}`.repeat(21)}/* not trusted as a comment */ createECDH(x)`;
    expect(withoutComments([line], 'a.js')).toEqual([line]);
    expect(withoutComments([`/${'a'.repeat(2000)}/ // far`], 'a.js')?.[0].endsWith('// far')).toBe(true);
  });
});

describe('a call that continues on the next line', () => {
  const lines = (...text: string[]) => scanText(text.join('\n'), 'a.py').findings.map((f) => [f.line, f.rule]);

  it('is found when the match spans the two lines', () => {
    expect(lines('crypto.generateKeyPairSync(', "  'rsa', { modulusLength: 2048 })")).toEqual([[1, 'signature-keygen']]);
    expect(lines('const key = crypto', ".createECDH('secp256k1')")).toEqual([[2, 'ecdh']]);
  });

  it('does not report a line for what stands whole on the next one', () => {
    expect(lines('FORMATS = (', '    b"ssh-ed25519",', '    b"ssh-rsa",', '    b"ssh-dss",', '    b"ecdsa-sha2-nistp256",', ')')).toEqual([[2, 'elliptic-curve'], [5, 'elliptic-curve']]);
  });

  it('reads # as a comment in GraphQL', () => {
    const result = scanText('# alg: "RS256"\ntype Key { alg: String }', 'schema.gql');
    expect([result.findings.length, result.commented.length]).toEqual([0, 1]);
  });
});

describe('hybrid names written with a hyphen', () => {
  it('are not reported as a classical key exchange', () => {
    expect(rulesFor('return nil, errors.New("invalid MLKEM768-X25519 public key")')).toEqual([]);
    expect(rulesFor('kex = "mlkem768-x25519" if pq else "X25519"')).toContain('ecdh');
    expect(rulesFor('const shared = x25519.getSharedSecret(a, b) // then ML-KEM')).toContain('ecdh');
    expect(rulesFor('createECDH(curve) // MLKEM768-X25519')).toContain('ecdh');
    expect(rulesFor('use(MLKEM768-X25519); k = x25519.getSharedSecret(a, b)')).toContain('ecdh');
    expect(rulesFor(`createECDH( ${'MLKEM768-X25519 '.repeat(50)}`)).toContain('ecdh');
  });
});

describe('names and uses', () => {
  const one = (line: string, file = 'a.js') => scanText(line, file).findings[0];
  const names = [
    "const SUPPORTED = ['RS256', 'ES256'];",
    "case 'RS256':",
    "if (alg === 'ES256') return true;",
    "if (alg !== 'ES256') return false;",
    'return errors.New("invalid X25519 recipient")',
    "ES256: 'prime256v1',",
    'when OpenSSL::PKey::RSA',
    "private const OID = '1.2.840.10045.2.1';",
    '"ext-sodium": "Support EdDSA (Ed25519) signatures",',
    '| "A128GCM"',
  ];
  const uses = [
    "jwt.sign(payload, key, { algorithm: 'RS256' })",
    "jwt.verify(token, key, { algorithms: ['RS256'] })",
    "id_token_signed_response_alg: 'RS256',",
    "crypto.createCipheriv('aes-128-gcm', key, iv)",
    "crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])",
    'if ed25519.Verify(pubKey, raw, signature) {',
    'der = key.sign(msg, ECDSA(hash))',
    'OpenSSL::PKey::RSA.new(2048)',
    'from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey',
    "const ecdh = crypto.createECDH('prime256v1');",
  ];

  it.each(names)('marks a bare name as named: %s', (line) => {
    expect(one(line)).toMatchObject({ named: true });
  });

  it.each(uses)('does not mark a call, import or setting as named: %s', (line) => {
    const finding = one(line);
    expect(finding).toBeDefined();
    expect(finding.named).toBeUndefined();
  });

  it('reads a name in a settings file as a use', () => {
    expect(one('Ciphers aes128-ctr', 'sshd_config').named).toBeUndefined();
    expect(one('ssl_ecdh_curve X25519;', 'nginx.conf').named).toBeUndefined();
    expect(one('KexAlgorithms curve25519-sha256', 'ssh.conf').named).toBeUndefined();
  });

  it('prefers a use over a name of the same severity on one line', () => {
    expect(one("const list = ['ECDH-ES']; const e = crypto.createECDH(curve);")).toMatchObject({ rule: 'ecdh' });
    expect(one("const list = ['ECDH-ES']; const e = crypto.createECDH(curve);").named).toBeUndefined();
    expect(one("const names = ['RS256']; crypto.createSign('RSA-SHA256');").named).toBeUndefined();
  });

  it('never lets a name hide a more severe use on the line', () => {
    expect(one("const names = ['RS256']; crypto.publicEncrypt(key, data);")).toMatchObject({ rule: 'rsa-encryption', severity: 'high' });
  });

  it('counts named findings in the summary and reports how many there are', () => {
    const root = mkdtempSync(join(tmpdir(), 'pqkit-named-'));
    try {
      writeFileSync(join(root, 'a.js'), "const A = ['RS256'];\ncrypto.createSign('RSA-SHA256');\n");
      const result = scan(root);
      expect(result.summary).toEqual({ high: 0, medium: 2, low: 0 });
      expect(result.named).toEqual({ high: 0, medium: 1, low: 0 });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('stays quick on a long line of names', () => {
    const line = `[${"'RS256', ".repeat(60000)}]`;
    const start = performance.now();
    scanText(line, 'a.js');
    expect(performance.now() - start).toBeLessThan(2000);
  });
});

describe('calls a parser found and the text rules had missed', () => {
  const lines = [
    'public_numbers = RSAPublicNumbers(e=e, n=n)',
    'numbers = RSAPrivateNumbers(',
    'p, q = rsa_recover_prime_factors(n, e, d)',
    'curve_obj = SECP256R1()',
    'return EllipticCurvePrivateNumbers(',
    'key = ec.EllipticCurvePublicKey.from_encoded_point(',
    'mgf=padding.MGF1(self.hash_alg()),',
    'return Ed448PublicKey.from_public_bytes(x)',
    'r, s = decode_dss_signature(der_sig)',
    'key = ec.derive_private_key(',
  ];
  it.each(lines)('reports %s as a use', (line) => {
    const finding = scanText(line, 'a.py').findings[0];
    expect(finding).toBeDefined();
    expect(finding.named).toBeUndefined();
  });
});
