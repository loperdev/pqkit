// Finds packages that implement classical public-key cryptography in dependency manifests
// and lockfiles. Like the rest of the scanner this reads lines, not package graphs.

export interface DependencyHit {
  name: string;
  ecosystem: string;
  line: number;
  text: string;
  locked: boolean;
}

interface Source {
  ecosystem: string;
  file: RegExp;
  locked: boolean;
  // The package name is the first capture group.
  line: RegExp;
}

const escape = (name: string) => name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const any = (names: string[]) => names.map(escape).join('|');

const NPM = any([
  'node-rsa', 'elliptic', 'jsrsasign', 'tweetnacl', 'jsonwebtoken', 'jose', 'node-jose', 'jws', 'jwa', 'node-forge', 'secp256k1',
  '@noble/curves', '@noble/secp256k1', '@noble/ed25519', 'libsodium-wrappers', 'sodium-native', 'ssh2', 'sshpk', 'openpgp', 'eccrypto',
  'crypto-browserify', 'browserify-sign', 'create-ecdh', 'diffie-hellman', 'public-encrypt', 'ursa', 'keypair',
]);
const PYPI = any(['cryptography', 'pycryptodome', 'pycryptodomex', 'pycrypto', 'rsa', 'ecdsa', 'pyjwt', 'python-jose', 'pynacl', 'paramiko', 'pyopenssl', 'ed25519', 'authlib', 'jwcrypto', 'm2crypto']);
const GO = any([
  'golang.org/x/crypto', 'github.com/golang-jwt/jwt', 'github.com/dgrijalva/jwt-go', 'github.com/lestrrat-go/jwx', 'github.com/go-jose/go-jose',
  'gopkg.in/square/go-jose.v2', 'gopkg.in/go-jose/go-jose.v2', 'filippo.io/edwards25519', 'github.com/btcsuite/btcd/btcec',
]);
const CARGO = any(['rsa', 'p256', 'p384', 'k256', 'ecdsa', 'ed25519-dalek', 'x25519-dalek', 'curve25519-dalek', 'ring', 'jsonwebtoken', 'openssl', 'secp256k1', 'sodiumoxide']);
const GEMS = any(['jwt', 'json-jwt', 'rbnacl', 'ed25519', 'x25519', 'net-ssh', 'openssl']);
const COMPOSER = any(['firebase/php-jwt', 'phpseclib/phpseclib', 'lcobucci/jwt', 'web-token/jwt-framework', 'paragonie/sodium_compat']);
const JAVA = 'bcprov-[\\w.-]+|bcpkix-[\\w.-]+|bcpg-[\\w.-]+|jjwt(?:-[\\w-]+)?|nimbus-jose-jwt|java-jwt|jose4j';
const DOTNET = any(['BouncyCastle', 'BouncyCastle.Cryptography', 'Portable.BouncyCastle', 'System.IdentityModel.Tokens.Jwt', 'Microsoft.IdentityModel.JsonWebTokens', 'jose-jwt', 'NSec.Cryptography']);

const SOURCES: Source[] = [
  { ecosystem: 'npm', file: /^package\.json$/, locked: false, line: new RegExp(`^\\s*"(${NPM})"\\s*:\\s*"`) },
  { ecosystem: 'npm', file: /^(?:package-lock|npm-shrinkwrap)\.json$/, locked: true, line: new RegExp(`^\\s*"(?:[^"]*node_modules/)?(${NPM})"\\s*:\\s*\\{`) },
  { ecosystem: 'npm', file: /^(?:yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/, locked: true, line: new RegExp(`^\\s*['"]?/?(${NPM})@`) },
  { ecosystem: 'PyPI', file: /^(?:requirements|constraints)[\w.-]*\.txt$/i, locked: false, line: new RegExp(`^\\s*(${PYPI})\\s*(?:[=<>!~\\[;#@]|$)`, 'i') },
  // The lookahead skips the project's own `name = "..."` line.
  { ecosystem: 'PyPI', file: /^(?:pyproject\.toml|Pipfile|setup\.py|setup\.cfg)$/, locked: false, line: new RegExp(`^(?!\\s*name\\s*=)(?:\\s*|.*?['"])(${PYPI})(?:\\s*=|\\s*[<>!~\\[]|['"])`, 'i') },
  { ecosystem: 'PyPI', file: /^(?:poetry\.lock|uv\.lock)$/, locked: true, line: new RegExp(`^name = "(${PYPI})"`, 'i') },
  { ecosystem: 'PyPI', file: /^Pipfile\.lock$/, locked: true, line: new RegExp(`^\\s*"(${PYPI})"\\s*:\\s*\\{`, 'i') },
  { ecosystem: 'Go', file: /^go\.mod$/, locked: false, line: new RegExp(`^\\s*(?:require\\s+)?(${GO})(?:/\\S*)?\\s+v\\d`) },
  { ecosystem: 'Go', file: /^go\.sum$/, locked: true, line: new RegExp(`^(${GO})(?:/\\S*)?\\s+v\\d`) },
  { ecosystem: 'crates.io', file: /^Cargo\.toml$/, locked: false, line: new RegExp(`^\\s*(?:\\[(?:[\\w.-]*dependencies)\\.)?(${CARGO})(?:\\]|\\s*=)`) },
  { ecosystem: 'crates.io', file: /^Cargo\.lock$/, locked: true, line: new RegExp(`^name = "(${CARGO})"`) },
  { ecosystem: 'RubyGems', file: /^Gemfile$|\.gemspec$/, locked: false, line: new RegExp(`(?:^\\s*gem|add(?:_runtime|_development)?_dependency)\\s*\\(?\\s*['"](${GEMS})['"]`) },
  { ecosystem: 'RubyGems', file: /^Gemfile\.lock$/, locked: true, line: new RegExp(`^ {4}(${GEMS}) \\(`) },
  { ecosystem: 'Packagist', file: /^composer\.json$/, locked: false, line: new RegExp(`^\\s*"(${COMPOSER})"\\s*:`) },
  { ecosystem: 'Packagist', file: /^composer\.lock$/, locked: true, line: new RegExp(`^\\s*"name"\\s*:\\s*"(${COMPOSER})"`) },
  { ecosystem: 'Maven', file: /^pom\.xml$/, locked: false, line: new RegExp(`<artifactId>\\s*(${JAVA})\\s*</artifactId>`) },
  { ecosystem: 'Maven', file: /^build\.gradle(?:\.kts)?$|^libs\.versions\.toml$/, locked: false, line: new RegExp(`[:'"](${JAVA})[:'"]`) },
  { ecosystem: 'NuGet', file: /\.(?:cs|fs|vb)proj$|^packages\.config$|^Directory\.Packages\.props$/, locked: false, line: new RegExp(`(?:Include|id)\\s*=\\s*"(${DOTNET})"`, 'i') },
];

const LOCKFILES = /^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|go\.sum|Cargo\.lock|Gemfile\.lock|composer\.lock)$/;

// Lockfiles hold hashes and long generated lines, so only their package names are read.
export const isLockfile = (basename: string) => LOCKFILES.test(basename);

export const isManifest = (basename: string) => SOURCES.some((source) => source.file.test(basename));

const MAX_LINE = 2000;

export function scanDependencies(text: string, basename: string): DependencyHit[] {
  const sources = SOURCES.filter((source) => source.file.test(basename));
  if (sources.length === 0) return [];
  const hits: DependencyHit[] = [];
  const seen = new Set<string>();
  const lines = text.split(/\r\n|\n|\r/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > MAX_LINE) continue;
    for (const source of sources) {
      const match = source.line.exec(line);
      if (!match) continue;
      const name = match[1];
      const key = `${source.ecosystem}:${name.toLowerCase()}`;
      if (seen.has(key)) break;
      seen.add(key);
      hits.push({ name, ecosystem: source.ecosystem, line: i + 1, text: line, locked: source.locked });
      break;
    }
  }
  return hits;
}
