export type Kind = 'unchecked' | 'key-exchange' | 'signature' | 'key-material' | 'symmetric' | 'dependency';
export type Severity = 'high' | 'medium' | 'low';

export interface Rule {
  id: string;
  kind: Kind;
  title: string;
  pattern: RegExp;
  // Show only the matched text, never the rest of the line (it may hold key material).
  sensitive?: boolean;
}

export const KINDS: Record<Kind, { severity: Severity; heading: string; why: string; fix: string }> = {
  unchecked: {
    severity: 'high',
    heading: 'Source files that could not be checked',
    why: 'These look like source code but could not be read, so nothing is known about them.',
    fix: 'Check them by hand, or split them so they can be scanned.',
  },
  'key-exchange': {
    severity: 'high',
    heading: 'Encryption and key exchange',
    why: 'Anything protected this way can be recorded today and decrypted once a large quantum computer exists.',
    fix: 'Move to hybrid key exchange (X25519 + ML-KEM-768). With pqkit: seal() and open().',
  },
  signature: {
    severity: 'medium',
    heading: 'Signatures',
    why: 'These can be forged once a large quantum computer exists. Past data is not exposed, so this is less urgent than encryption.',
    fix: 'Plan a move to ML-DSA or a hybrid. With pqkit: sign() and verify(). For JWTs and certificates, check whether your library or provider supports ML-DSA yet.',
  },
  'key-material': {
    severity: 'medium',
    heading: 'Keys and certificates',
    why: 'Classical keys and certificates will have to be reissued with new algorithms.',
    fix: 'List where each one is used and who issues it. A private key committed to a repository is a problem today, whatever the algorithm.',
  },
  symmetric: {
    severity: 'low',
    heading: 'Symmetric encryption',
    why: 'Quantum search weakens 128-bit keys; 256-bit keys keep a comfortable margin.',
    fix: 'Use AES-256 or ChaCha20-Poly1305.',
  },
  dependency: {
    severity: 'low',
    heading: 'Dependencies that implement classical cryptography',
    why: 'These packages provide RSA, elliptic-curve or Diffie-Hellman operations. Where your own code calls them is listed above when it was found; a package in a lockfile only may be used by another dependency.',
    fix: 'Check whether each one has a post-quantum or hybrid mode and plan the upgrade. For a lockfile-only entry, find which direct dependency brings it in.',
  },
};

// Order matters: the first rule that matches a line wins, so specific rules come before broad ones.
export const RULES: Rule[] = [
  {
    id: 'rsa-encryption',
    kind: 'key-exchange',
    title: 'RSA encryption',
    pattern: /\b(?:publicEncrypt|privateDecrypt)\s*\(|RSA-OAEP|RSA_PKCS1_OAEP|PKCS1_OAEP|RSA\/ECB|\brsa\.Encrypt(?:OAEP|PKCS1v15)\b|\bpadding\.OAEP\b|\bRSA1_5\b|Cipher\.getInstance\(\s*"RSA|\bPkcs1v15Encrypt\b|\bRSA_(?:public_encrypt|private_decrypt)\b|\bopenssl_(?:public_encrypt|private_decrypt)\b|(?<!\.(?:sign|verify)\([^)]{0,80})\bpadding\.PKCS1v15\b|\bEVP_PKEY_(?:encrypt|decrypt)\b/,
  },
  {
    id: 'rsa-encryption-php',
    kind: 'key-exchange',
    title: 'RSA encryption (PHP openssl)',
    pattern: /\bopenssl_(?:public_encrypt|private_decrypt|seal|open|pkey_derive|dh_compute_key)\s*\(|OPENSSL_KEYTYPE_DH/i,
  },
  {
    id: 'rsa-encryption-more',
    kind: 'key-exchange',
    title: 'RSA / ECIES encryption',
    pattern: /\brsa\.Decrypt(?:OAEP|PKCS1v15)\b|\brsa\.OAEPOptions\b|\bRSAEncryptionPadding\b|\bRSA(?:OAEP|PKCS1)KeyExchange(?:Formatter|Deformatter)\b|\b(?:public_encrypt|private_decrypt)\b|\bPKCS1_v1_5\b|\brsa\.(?:encrypt|decrypt|newkeys)\s*\(|\bOaep::new\b|\bOAEP(?:ParameterSpec|Encoding|Padding)\b|ENCRYPTION_(?:PADDING_RSA|OAEP)|RSAES[-_](?:OAEP|PKCS1)|\brsaEncryption(?:OAEP|PKCS1|Raw)\w*|\bSecKeyCreate(?:Encrypted|Decrypted)Data\b|\becies\w*|\bECIES\w*|\bmbedtls_rsa_(?:pkcs1|rsaes_oaep)_(?:en|de)crypt\b|\bEVP_PKEY_(?:encrypt|decrypt|encapsulate|decapsulate)(?:_init)?\b|\bopenssl\s+(?:pkeyutl|rsautl)\b|\bopenssl\s+smime\s+-(?:en|de)crypt\b|\bgpg\b[^|;&]{0,80}?(?:--encrypt|-e\b)|\.rsa\.generateKeyPair\b|\bnew\s+(?:NodeRSA|JSEncrypt)\b|\beccrypto\.(?:encrypt|derive)\b/,
  },
  {
    id: 'tls-groups',
    kind: 'key-exchange',
    title: 'TLS key-exchange groups set by hand',
    pattern: /\b(?:ecdhCurve|ssl_ecdh_curve|CurvePreferences)\b|\bSSLOpenSSLConfCmd\s+(?:Curves|Groups)\b/,
  },
  {
    id: 'tls-groups-more',
    kind: 'key-exchange',
    title: 'TLS key exchange or DH parameters set by hand',
    pattern: /\bssl_dhparam\b|\bSSLOpenSSLConfCmd\s+(?:DHParameters|ECDHParameters)\b|\bssl-dh-param-file\b|\btune\.ssl\.default-dh-param\b|\bssl-default-bind-curves\b|\bset_ecdh_curve\b|\becdh_curves\b|\btmp_dh_callback\b|\bSSL_CTX_set_tmp_(?:dh|ecdh)\w*|\bSSL_CTX_set1_(?:curves|groups)(?:_list)?\b|\bSSL_CTX_set_ecdh_auto\b|\bTLS_(?:ECDHE|DHE|ECDH|DH|RSA)_(?:\w+_)?WITH_\w+|(?<![\w-])k?(?:EECDH|ECDHE?|EDH|DHE?)\+[A-Za-z]|\bopenssl\s+dhparam\b|^\s*(?:Groups|Curves)\s*=|(?<![\w-])(?:--curves|-groups|tls-groups|ecdh-curve|jdk\.tls\.namedGroups|with_kx_groups)\b|\becdh-sha2-nistp\d+|\bdiffie-hellman-group\w*|\bcurve25519-sha256\b|\bmodp\d{4}\b|\becp(?:256|384|521)\b/,
  },
  {
    id: 'kx-keygen',
    kind: 'key-exchange',
    title: 'Key-exchange key generation',
    pattern: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`](?:x25519|x448|dh)['"`]/,
  },
  {
    id: 'ecdh',
    kind: 'key-exchange',
    title: 'Elliptic-curve key exchange (ECDH)',
    pattern: /\bcreateECDH\s*\(|\bECDH-ES\b|['"`]ECDH['"`]|\b[xX](?:25519|448)\b(?!\/)|\bgetSharedSecret\s*\(|\bdiffieHellman\s*\(|\bec\.ECDH\b|"crypto\/ecdh"|\bX25519(?:PrivateKey|PublicKey)\b|\bEVP_PKEY_derive\b|\bECDH_compute_key\b|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\b|\bdiffie_hellman\s*\(/,
  },
  {
    id: 'key-exchange-more',
    kind: 'key-exchange',
    title: 'Key exchange (ECDH / DH / X25519)',
    pattern: /\bECDiffieHellman\w*|\bDeriveKey(?:Material|FromHash|FromHmac|Tls)\b|\bKeyAgreement\b|\bsharedSecretFromKeyAgreement\b|\becdhKeyExchange\w*|\bSecKeyCopyKeyExchangeResult\b|\bcomputeSecret\s*\(|\b(?:dh_)?compute_key\b|\bOpenSSL::PKey::DH\b|\bDH_(?:new|generate_key|generate_parameters(?:_ex)?|compute_key)\b|\bEVP_PKEY_(?:X25519|X448|DHX?)\b|\bEVP_PKEY_derive\w*|\bmbedtls_(?:ecdh|dhm)_\w+|\bcurve25519_donna\b|"golang\.org\/x\/crypto\/(?:curve25519|nacl\/box)"|\becdh\.(?:P256|P384|P521|X25519)\s*\(|\.ECDH\s*\(|\bx25519[-_]dalek\b|\b(?:p256|p384|p521|k256)::ecdh\b|\bEphemeralSecret\b|\bagreement::(?:agree_ephemeral|ECDH_P\d+|X25519|EphemeralPrivateKey)\b|\bX(?:25519|448)(?:Agreement|PrivateKey|PublicKey|HkdfSha\d+)\b|\bECDHC?(?:Basic)?Agreement\b|\bDhkem\w+|\bKEM_(?:X25519|X448|P256|P384|P521)\w*|\bCurve25519_HKDF\w*|\bP(?:256|384|521)_SHA\d+_\w+|\bDH(?:ParameterSpec|ParameterNumbers)\b|\bCrypto\.Protocol\.DH\b|\bhazmat\.primitives\.asymmetric\s+import\b[^#]*\b(?:dh|x25519|x448)\b|\bgenerate_sharedsecret\w*|\bX25519\s*\(|\bKeyPairGenerator\.getInstance\(\s*"(?:XDH|X25519|X448|DH|DiffieHellman)"|\bScalarMult\s*\(|\bDeriver::new\b|\bkey\w*\.derive\s*\(\s*\w+\.getPublic\b|\b(?:age-keygen|wg\s+genkey)\b|\b(?:Curve25519|X25519)::Scalar\b/,
  },
  {
    id: 'sodium-box',
    kind: 'key-exchange',
    title: 'NaCl / libsodium public-key encryption',
    pattern: /\bnacl\.box\b|\bcrypto_box(?![a-z])\w*|\bcrypto_kx_\w+|\bcrypto_scalarmult\w*/,
  },
  {
    id: 'sodium-box-more',
    kind: 'key-exchange',
    title: 'NaCl / libsodium public-key encryption',
    pattern: /(?<![A-Za-z0-9])(?:sodium_)?crypto_(?:box|kx|scalarmult)(?![a-z])\w*|\bnacl\.scalarMult\b|\bnacl\.public\b|\bSealedBox\b|\bRbNaCl::(?:Box|SimpleBox|PrivateKey)\b|\bbox\.(?:Seal|Open|GenerateKey|SealAnonymous|OpenAnonymous|Precompute)\b|\b(?:Sealed)?PublicKeyBox\b|\bsodiumoxide::crypto::(?:box_|sealedbox)\b|\bcrypto_box::|\bsodium\.box\.(?:seal|open|keyPair)\b|^\s*box\s*=\s*Box\(/,
  },
  {
    id: 'classical-negotiation',
    kind: 'key-exchange',
    title: 'Classical key exchange in TLS or SSH settings',
    pattern: /\bKexAlgorithms\b|\bECDHE-(?:RSA|ECDSA)\b|\bDHE-RSA\b/,
  },
  {
    id: 'key-exchange-config',
    kind: 'key-exchange',
    title: 'RSA encryption or DH parameters',
    pattern: /\brsa\.Encrypt\s*\(|\bdh\d{4}\.pem\b|\bserver-key-exchange\b|->getPublicKey\(\)->encrypt\(/,
  },
  {
    id: 'diffie-hellman',
    kind: 'key-exchange',
    title: 'Diffie-Hellman key exchange',
    pattern: /\b(?:create|get)DiffieHellman(?:Group)?\s*\(|\bdh\.generate_parameters\b|KeyAgreement\.getInstance\(\s*"(?:DH|ECDH|X25519|DiffieHellman)/,
  },
  {
    id: 'private-key',
    kind: 'key-material',
    title: 'Private key stored in a file',
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/i,
    sensitive: true,
  },
  {
    id: 'pqkit-secret-key',
    kind: 'key-material',
    title: 'pqkit secret key stored in a file',
    pattern: /pqkit-v1-(?:enc|sig)-sec:/,
    sensitive: true,
  },
  {
    id: 'certificate',
    kind: 'key-material',
    title: 'Public key or certificate',
    pattern: /-----BEGIN (?:RSA PUBLIC KEY|PUBLIC KEY|CERTIFICATE)-----/,
    sensitive: true,
  },
  {
    id: 'ssh-key',
    kind: 'key-material',
    title: 'SSH key',
    pattern: /\bssh-(?:rsa|ed25519|dss)\s+AAAA|\becdsa-sha2-nistp\d+\s+AAAA|\bssh-keygen\b(?=[^|;&]{0,120}?-t\s*(?:rsa|ecdsa|ed25519|dsa)\b)/,
    sensitive: true,
  },
  {
    id: 'openssl-keygen',
    kind: 'key-material',
    title: 'Classical key generated with OpenSSL',
    pattern: /\bopenssl\s+(?:genrsa|ecparam|dsaparam)\b|\bopenssl\s+genpkey\b[^|;&]{0,120}?-algorithm\s+(?:RSA|EC|ED25519|X25519)\b/i,
  },
  {
    id: 'key-config',
    kind: 'key-material',
    title: 'Classical key type in configuration or tooling',
    pattern: /["']?\bkty["']?\s*[:=]\s*["']?(?:RSA|EC|OKP)\b|^\s*(?:(?:key_|signing_|encryption_)?algorithm|ecdsa_curve)\s*[:=]\s*"?(?:RSA\w*|ECDSA|EC_\w+|Ed25519|ED25519|P(?:256|384|521))\b|\balgorithm:\s*(?:RSA|ECDSA|Ed25519)\b|\b(?:customer_master_)?key[-_]spec\b\s*[=:]?\s*"?(?:RSA|ECC)_\w+|\b(?:ECC_(?:NIST|SECG)_\w+|RSAES_OAEP_\w+)\b|-newkey\s+(?:rsa|ec)\b|-keyalg\s+(?:RSA|EC|DSA)\b|--kty[ =](?:RSA|EC|OKP)\b|--key-type[ =](?:rsa|ecdsa)\b|--rsa-key-size\b|\brsa(?:2048|3072|4096)\b|\bopenssl\s+(?:rsa|ec|dsa|req)\b|\bopenssl\s+dgst\b[^|;&]{0,80}?-sign\b|\bssh_host_(?:rsa|ecdsa|ed25519|dsa)_key\b|\b(?:PubkeyAccepted(?:KeyTypes|Algorithms)|HostKeyAlgorithms|CASignatureAlgorithms)\b|\brsa-sha2-\d+\b|\bssh-keygen\s+-(?:A|b)\b|\b1\.2\.840\.113549\.1\.1\.\d+\b|\b1\.2\.840\.10045\.[234]\.\d[\d.]*|\b1\.3\.101\.11[0-3]\b|\bcfssl\s+gencert\b|\bmkcert\b|\bquick-generate-key\b|\bWallet\.createRandom\b|\bopenpgp\.generateKey\b|\bpki\.createCertificate\b/,
  },
  {
    id: 'jwt-algorithm',
    kind: 'signature',
    title: 'JWT signed with RSA or elliptic curves',
    pattern: /['"`](?:RS|PS|ES)(?:256|384|512)['"`]|['"`]ES256K['"`]|['"`]EdDSA['"`]/,
  },
  {
    id: 'signature-keygen',
    kind: 'signature',
    title: 'RSA or elliptic-curve key generation',
    pattern: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`](?:rsa|rsa-pss|ec|ed25519|ed448|dsa)['"`]|\b(?:rsa|ec|dsa)\.generate_private_key\b|\bRSA\.generate\s*\(|KeyPairGenerator\.getInstance\(\s*"(?:RSA|EC|DSA|Ed25519)/,
  },
  {
    id: 'classical-signing',
    kind: 'signature',
    title: 'RSA or ECDSA signing',
    pattern: /\bcreate(?:Sign|Verify)\s*\(\s*['"`](?:RSA|ecdsa|sha\d+WithRSA)|['"`](?:RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|Ed25519|Ed448)['"`]|Signature\.getInstance\(\s*"\w*(?:RSA|ECDSA|DSA)/i,
  },
  {
    id: 'classical-signing-php',
    kind: 'signature',
    title: 'OpenSSL signing or key generation (PHP)',
    pattern: /\bopenssl_(?:sign|verify|pkey_new|csr_new|csr_sign)\s*\(/i,
  },
  {
    id: 'classical-signing-more',
    kind: 'signature',
    title: 'RSA / ECDSA / EdDSA signing or keys',
    pattern: /\bSHA\d+[Ww]ith(?:RSA|ECDSA|DSA)\w*|\bsha\d+WithRSAEncryption\b|\brsaEncryption\b|\bid-ecPublicKey\b|\becdsa-with-SHA\d+|\bRSASSA\w*|\b(?:RSA|ECDsa|DSA)\.Create\s*\(|\b(?:RSACryptoServiceProvider|RSACng|ECDsaCng|RsaSecurityKey|ECDsaSecurityKey|RSASignaturePadding)\b|\bSecurityAlgorithms\.(?:Rsa|Ecdsa)\w+|\brsa\.(?:GenerateKey|Sign\w+|Verify\w+|sign|verify)\b|\becdsa\.(?:GenerateKey|Sign\w*|Verify\w*)\b|\belliptic\.P(?:224|256|384|521)\s*\(|\bSigningMethod(?:(?:RS|PS|ES)\d+|EdDSA)\b|\b(?:SignatureAlgorithm|JWSAlgorithm|Algorithm)(?:\.|::)(?:(?:RS|PS|ES)(?:256|384|512)|(?:RSA|ECDSA)\d+|EdDSA)\b|\bx509\.(?:SHA\d+WithRSA\w*|ECDSAWithSHA\d+|ParsePKCS1PrivateKey|ParseECPrivateKey)\b|\bKeyFactory\.getInstance\(\s*"(?:RSA|EC|DSA)|\bKEY_ALGORITHM_(?:RSA|EC)\b|\bRSA(?:KeyGenParameterSpec|PublicKeySpec|PrivateKeySpec|SSASigner|KeyPairGenerator)\b|\bRsaKeyPairGenerator\b|\bECGenParameterSpec\b|\b(?:ECDSA|Ed25519)Signer\b|\bRSA_(?:new|generate_key(?:_ex)?|sign|verify)\b|\bEC_KEY_\w+|\bECDSA_\w+|\bEVP_PKEY_(?:RSA|EC|ED25519|ED448|DSA)\b|\bEVP_(?:RSA|EC)_gen\b|\bEVP_PKEY_(?:sign|verify|keygen)\w*|\bEVP_Digest(?:Sign|Verify)\w*|\bDSA_generate_\w+|\bPEM_(?:read|write)\w*(?:RSA|EC|DSA)\w*|\bED25519_(?:sign|verify|keypair)\b|\bmbedtls_(?:rsa|ecdsa|ecp)_\w+|\bOpenSSL::PKey\b|\bOPENSSL_KEYTYPE_(?:RSA|EC|DSA)\b|\bkSecAttrKeyType(?:RSA|EC\w*)\b|\bSecKeyCreate(?:RandomKey|Signature)\b|\b(?:Curve25519|P256|P384|P521|_RSA)\.Signing\b|\b(?:rsa|ecdsa)Signature\w+|\bRsa(?:PrivateKey|PublicKey|KeyPair)\b|\buse\s+rsa::|^\s*(?:rsa|p256|p384|k256|ed25519-dalek|x25519-dalek|secp256k1)\s*=\s*["{]|\bed25519[-_]dalek\b|\b(?:p256|p384|k256)::ecdsa\b|\b(?:Ed25519|Ecdsa)(?:KeyPair|SigningKey|VerifyingKey)\b|\b(?:ECDSA_P\d+|RSA_PKCS1|RSA_PSS)_\w+|\bEc(?:Key|Group)::|\bRsa::generate\b|\bparamiko\.(?:RSAKey|ECDSAKey|Ed25519Key|DSSKey)\b|\bnacl\.sign(?:ing)?\b|\b(?:RbNaCl|Ed25519)::SigningKey\b|\b(?:sodium_)?crypto_sign(?![a-z])\w*|\bCrypto\.Signature\b|\bpkcs1_15\b|\bDSS\.new\b|\bTYPE_(?:RSA|DSA|EC)\b|\bRSA::createKey\b|\bCrypt\\RSA\b|\bCryptoPP::(?:RSA|ECDSA|DSA)\b|\bSigningKey(?:::|\.)generate\b|\bNIST(?:192|224|256|384|521)p\b|\bfrom\s+cryptography\.hazmat\.primitives\.asymmetric\b|\bpadding\.PSS\b|\bsign_pss\b|\bdsa_sign_asn1\b|\bsigalgs\b|\becdsa_secp\d+r1_sha\d+|\brsa_pss_\w+|\bGetSigner\(\s*"|\bCertificateRequest\(|\bRSA(?:Public|Private)Numbers\b|\bEllipticCurve(?:Public|Private)(?:Numbers|Key)\b|\brsa_(?:recover_prime_factors|crt_(?:dmp1|dmq1|iqmp))\b|\bSECP(?:192|224|256|384|521)[RK]1\b|\b(?:de|en)code_dss_signature\b|\bec\.derive_private_key\b|\bpadding\.MGF1\b/,
  },
  {
    id: 'signing-calls',
    kind: 'signature',
    title: 'Signing or verifying with a classical key',
    pattern: /\bcrypto\.(?:sign|verify)\s*\(|\bcreate(?:Sign|Verify)\s*\(|\bnew\s+EC\s*\(|\bssh\.ParsePrivateKey\b|\btls_private_key\b|\brsa_bits\b|\bdefault_bits\s*=|\bsignAsync\s*\(|\bpadding\.(?:PKCS1v15|PSS)\b/,
  },
  {
    id: 'classical-library',
    kind: 'signature',
    title: 'RSA or elliptic-curve library',
    pattern: /"crypto\/(?:rsa|ecdsa|elliptic|ed25519|dsa)"|\bfrom Crypto\.PublicKey import\b|\bEd(?:25519|448)(?:PrivateKey|PublicKey)\b|['"`](?:node-rsa|elliptic|jsrsasign|tweetnacl|@noble\/curves[^'"`]*|@noble\/secp256k1|@noble\/ed25519)['"`]/,
  },
  {
    id: 'elliptic-curve',
    kind: 'signature',
    title: 'Elliptic curve named',
    pattern: /\b(?:secp256k1|secp256r1|secp384r1|secp521r1|prime256v1|P-256|P-384|P-521|ed25519|Ed25519|ECDSA|ecdsa)\b/,
  },
  {
    id: 'aes-128',
    kind: 'symmetric',
    title: '128-bit symmetric key',
    pattern: /\baes[-_]?128\b|\bA128(?:GCM|CBC|KW)\b/i,
  },
];

// Names with a parameter set, so that "kyberpunk" or a to-do note is not listed as use.
export const QUANTUM_SAFE = /\b(?:ml[-_]?kem|kyber)[-_]?(?:512|768|1024)(?!\d)|\bml[-_]?dsa[-_]?(?:44|65|87)(?!\d)|\bdilithium[235]\b|\bslh[-_]?dsa\b|\bsphincs\+|\bX25519MLKEM768\b|\bmlkem768x25519\b|\bfrom ['"]pq(?:tool)?kit['"]/i;

// A key-exchange setting is not reported when everything it lists is a hybrid.
export const HYBRID_NAME = /mlkem|kyber|sntrup/i;
export const HYBRID_RULES: readonly string[] = ['tls-groups', 'tls-groups-more', 'classical-negotiation', 'kx-keygen', 'key-exchange-more', 'elliptic-curve'];

// Parts of a rule that match an algorithm's name and nothing else. Such a match is marked
// as named unless the text around it shows a call, an import or a setting.
const ALL = /^/;
export const NAMES: Record<string, RegExp> = {
  'rsa-encryption': /^(?:RSA-OAEP|RSA1_5)$/,
  'tls-groups-more': /^(?:ecdh-sha2-nistp\d+|diffie-hellman-group\w*|curve25519-sha256|modp\d{4}|ecp\d+)$/,
  ecdh: /^(?:ECDH-ES|['"`]ECDH['"`]|[xX](?:25519|448))$/,
  'key-config': /^(?:rsa-sha2-\d+|rsa\d{4}|[\d.]+)$/,
  'jwt-algorithm': ALL,
  'classical-signing': /^['"`].*['"`]$/,
  'classical-signing-more': /^(?:RSASSA\w*|EC_KEY_[A-Z_]+|OpenSSL::PKey|SHA\d+[Ww]ith\w+|sha\d+WithRSAEncryption|rsaEncryption|id-ecPublicKey|ecdsa-with-SHA\d+)$/,
  'elliptic-curve': ALL,
  'aes-128': ALL,
};
