# pqkit format, version 1

This document describes the bytes pqkit produces, in enough detail for someone to
write a compatible implementation in another language.

pqkit does not define any new cryptographic algorithm. It combines published ones.
Every operation is hybrid: one classical algorithm and one post-quantum algorithm.
A signature holds as long as either signature algorithm does. Sealed data holds if
ML-KEM holds, or if the classical key exchange holds and ML-KEM keeps a weaker
property that both hybrid designs rely on (an attacker cannot find a second
ciphertext for the same shared secret). SHA-2, SHA-3, HKDF and ChaCha20-Poly1305
must hold in every case.

## Suites

A suite is a fixed set of algorithms. There are two.

| | Suite 1, "standard" | Suite 2, "high" |
|---|---|---|
| Key exchange | X-Wing (ML-KEM-768 + X25519) | MLKEM1024-P384 (ML-KEM-1024 + P-384) |
| Hash `H` | SHA-256 | SHA-512 |
| Key derivation | HKDF with `H` | HKDF with `H` |
| Encryption | ChaCha20-Poly1305 | ChaCha20-Poly1305 |
| Classical signature | Ed25519 | Ed448 |
| Post-quantum signature | ML-DSA-65 | ML-DSA-87 |
| NIST security category of the post-quantum part | 3 | 5 |

References: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), RFC 7748 (X25519), RFC 8032
(Ed25519, Ed448), RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305),
draft-connolly-cfrg-xwing-kem-10 (X-Wing),
draft-irtf-cfrg-concrete-hybrid-kems-03 (MLKEM1024-P384).

Both key-exchange constructions are Internet-Drafts, not finished standards, and
both drafts have later revisions than the ones named here. Because a draft can
change, the sections below state the exact construction pqkit uses. Each suite
keeps its construction even if the draft moves on; a changed construction would get
a new suite number.

Suite 2 uses the algorithm strengths that CNSA 2.0 names for key exchange and
signatures. It is **not** CNSA 2.0 compliant: that profile requires AES-256 for
encryption and validated implementations.

## Notation

`||` is concatenation. All lengths are in bytes. `utf8(x)` is the UTF-8 encoding of
a string, with no terminator. `H` is the suite's hash.

Messages, plaintexts and contexts are byte strings. An implementation that accepts
text must encode it as UTF-8 and must refuse text that is not well-formed Unicode
(for example an unpaired UTF-16 surrogate) instead of substituting a replacement
character; otherwise two different texts would map to the same bytes.

## Header

Every blob starts with the same 6 bytes:

| Offset | Length | Value |
|---|---|---|
| 0 | 3 | `50 51 4B` (ASCII `PQK`) |
| 3 | 1 | format version, `01` |
| 4 | 1 | type: `01` sealed data, `02` signature, `03` signed and sealed data |
| 5 | 1 | suite, `01` or `02` |

A reader that meets a version or suite it does not know must refuse the blob, and
must not describe it using the algorithms of a version it does know. The suite of a
blob must equal the suite of the key used with it.

## Keys

Keys are text:

```
pqkit-v1-<kind>:<base64url( suite || key bytes )>
```

Base64url is RFC 4648 section 5 without padding. Decoders must reject padding,
characters outside the alphabet, and non-zero trailing bits. Key text may come from
an untrusted party, so check its length before decoding it. Without surrounding
whitespace no valid key is longer than 3,551 characters; pqkit refuses any input
over 8,192 characters before looking at it further.

The suite is one byte. The key bytes are the raw key, in the layouts below.

Spaces, tabs, carriage returns and line feeds before or after a key are ignored,
because keys are commonly read from files and environment variables. No other
surrounding characters are allowed, including a byte-order mark.

| Kind | Key bytes | Suite 1 | Suite 2 |
|---|---|---|---|
| `enc-pub` | key-exchange public key | 1216 | 1665 |
| `enc-sec` | key-exchange seed | 32 | 32 |
| `sig-pub` | classical public key `\|\|` ML-DSA public key | 32 + 1952 | 57 + 2592 |
| `sig-sec` | classical seed `\|\|` ML-DSA seed | 32 + 32 | 57 + 32 |

The two seeds in a signing secret key are independent random values. The classical
seed is the RFC 8032 private key; the ML-DSA seed is the FIPS 204 `ξ`.

## Key exchange

### Suite 1: X-Wing

As specified in draft-connolly-cfrg-xwing-kem-10. In full:

**Keys.** From the 32-byte seed:

```
expanded = SHAKE-256(seed, 96)
(pk_M, sk_M) = ML-KEM-768.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
sk_X = expanded[64:96]
pk_X = X25519(sk_X, base point)
public key = pk_M (1184) || pk_X (32)
```

**Encapsulate.** With a random 32-byte X25519 secret `e`:

```
(ct_M, ss_M) = ML-KEM-768.Encaps(pk_M)
ct_X = X25519(e, base point)
ss_X = X25519(e, pk_X)
ciphertext = ct_M (1088) || ct_X (32)
shared_secret = SHA3-256(ss_M || ss_X || ct_X || pk_X || 5C 2E 2F 2F 5E 5C)
```

**Decapsulate.** `ss_M = ML-KEM-768.Decaps(sk_M, ct_M)`, `ss_X = X25519(sk_X, ct_X)`,
then the same hash. An X25519 result of all zero bytes must be rejected, when
sealing and when opening. This is deliberately stricter than the draft, which
accepts such values: a public key or ciphertext with a small-order X25519 part
works with a plain X-Wing implementation and is refused here. Other unusual
X25519 values (the high bit set, or a value not below the field prime) are
accepted and reduced as RFC 7748 describes.

`test/kat/xwing.json` holds the draft's test vectors. The files in `test/kat` are
copied from the two Internet-Drafts named above.

### Suite 2: MLKEM1024-P384

As specified in draft-irtf-cfrg-concrete-hybrid-kems-03, section 4.3. In full:

**Keys.** From the 32-byte seed:

```
expanded = SHAKE-256(seed, 112)
(pk_M, sk_M) = ML-KEM-1024.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
sk_P = expanded[64:112] as a big-endian integer; if it is not in [1, n-1], key
       generation fails and a new seed must be chosen (probability below 2^-192)
pk_P = sk_P · G, as a 97-byte uncompressed SEC 1 point
public key = pk_M (1568) || pk_P (97)
```

**Encapsulate.** With an ephemeral P-384 scalar `e`:

```
(ct_M, ss_M) = ML-KEM-1024.Encaps(pk_M)
ct_P = e · G, uncompressed (97)
ss_P = X coordinate of e · pk_P (48)
ciphertext = ct_M (1568) || ct_P (97)
shared_secret = SHA3-256(ss_M || ss_P || ct_P || pk_P || utf8("MLKEM1024-P384"))
```

**Decapsulate.** `ss_M = ML-KEM-1024.Decaps(sk_M, ct_M)`, `ss_P` is the X
coordinate of `sk_P · ct_P`, then the same hash. `ct_P` and `pk_P` must be checked
to be valid points on P-384 before use. Their first byte must be `04`; compressed
and hybrid encodings are rejected.

`test/kat/mlkem1024-p384.json` holds three of the draft's test vectors.

## Sealed data

```
header || kem_ciphertext || commitment (32) || body (plaintext length + 16)
```

Overhead is 1174 bytes in suite 1 and 1719 in suite 2.

To seal `plaintext` for public key `pk` with optional `context` (any length, default empty):

1. `(kem_ciphertext, shared_secret) = Encapsulate(pk)`
2. `okm = HKDF-H(ikm = shared_secret, salt = empty, info = utf8("pqkit/v1/seal") || header || H(kem_ciphertext) || H(pk) || H(context), length = 64)`
3. `key = okm[0..32]`, `commitment = okm[32..64]`
4. `body = ChaCha20-Poly1305.Encrypt(key, nonce = twelve zero bytes, aad = header || context, plaintext)`

The nonce is fixed because each message has its own key. The ciphertext, public
key and context are hashed so that `info` has a fixed length (every part of it is
then unambiguous) and stays under the 1024 bytes common HKDF interfaces allow.
`H(context)` of an empty context is the hash of the empty string.

ChaCha20-Poly1305 does not commit to its key: someone who knows two keys can build
one body that both accept. The commitment closes that. It is a second output of
the same key derivation, so a blob with a given commitment fixes the shared
secret, the recipient key, the KEM ciphertext, the header and the context, and so
the message key. 32 bytes give about 128 bits of collision resistance; it must not
be shortened.

Sealing must fail if `pk` is not a valid public key for the suite (the FIPS 203
encapsulation key check, and for suite 2 the P-384 point check). It must also fail
if the ML-KEM vector in `pk` (the first 1152 bytes in suite 1, 1536 in suite 2) is
all zero: with such a key the ML-KEM shared secret can be read from the ciphertext.

To open, first check the framing: the header must have type `01` and the suite of
the key, and the blob must be at least header + KEM ciphertext + 32 + 16 bytes long.
Then decapsulate with the secret key, derive `pk` from the secret key, repeat steps
2 and 3, compare the derived commitment with the stored one in constant time, and
decrypt. The blob must be refused if the commitment differs, even when the
Poly1305 tag is valid. Any failure of decapsulation, key derivation, the
commitment check or decryption must be reported as one error that does not say
which step failed. The Poly1305 tag is the
last 16 bytes of the body. HKDF's empty salt is the zero-length salt of RFC 5869.
`H(pk)` hashes the raw public key bytes, without the suite byte.

Sealed data is anonymous: anyone who has the public key can make it. To show who
made it, sign it.

## Signatures

```
header || classical_signature || ml_dsa_signature
```

| | Suite 1 | Suite 2 |
|---|---|---|
| Classical signature | 64 | 114 |
| ML-DSA signature | 3309 | 4627 |
| Total with header | 3379 | 4747 |

The signature is detached; it does not contain the message.

To sign `message` with optional `context` (0 to 255 bytes, default empty), where
`pk` is the signing public key:

```
M' = utf8("pqkit/v1/sign") || header || byte(length(context)) || context || H(pk) || SHA-512(message)
```

The message is hashed with SHA-512 in both suites. Both algorithms sign `M'`:

- Ed25519 or Ed448 as in RFC 8032: the pure variant, no prehash, and for Ed448 an
  empty context. Verification is strict: reject non-canonical encodings of the
  public key, `R` or `S` (`S` must be below the group order). The public key and
  `R` must each have exactly the prime group order: reject the identity, and
  reject any point that multiplying by the group order does not take to the
  identity. With those checks the cofactored and cofactorless verification
  equations agree, so every implementation reaches the same answer. ZIP-215 style
  lenient verification must not be used.
- ML-DSA as in FIPS 204 `ML-DSA.Sign`, with the ML-DSA context string set to the 13
  bytes `utf8("pqkit/v1/sign")` in both suites. (The caller's `context` goes into
  `M'` only.) Hedged or deterministic signing are both acceptable; hedged is
  recommended. A verifier must reject a public key
  whose `t1` part (everything after the first 32 bytes) is all zero: anyone can
  forge signatures for such a key.

The `header` in `M'` is the signature's own header (type `02`). `H(pk)` hashes the
raw public key bytes, without the suite byte. A signature must have exactly the
length given above.

Ed25519 and Ed448 signatures are deterministic and ML-DSA signatures are normally
randomised, so signing the same message twice gives different bytes. Do not use
signature bytes as an identifier for a message.

A signature is valid only if **both** component signatures verify over `M'`. A
verifier must check both and must not accept one alone. Because the components
sign `M'` and not `message`, neither can be reused as an ordinary signature on the
same message. The ML-DSA half also fails ordinary ML-DSA verification (empty
context string) on every message, `M'` included; RFC 10073 composite signatures
bind their ML-DSA component the same way. The classical half has no such
separation: Ed25519 has no context input, so it is a valid Ed25519 signature on
`M'`. Never use a pqkit component key on its own.

## Signed and sealed data

One blob that only the recipient can open and that proves who sent it.

```
header (type 03) || kem_ciphertext || commitment (32) || body
body = ChaCha20-Poly1305 of (signature || message)
```

Overhead is 4553 bytes in suite 1 and 6466 in suite 2. The signing key and the
encryption key must be of the same suite.

To make it for recipient key `pk` from sender signing key pair (`spk`, secret) with
optional `context` (any length, default empty):

1. `to_sign = H(pk) || H(context) || message`
2. `signature` = a pqkit signature (previous section, complete with its type `02`
   header) over `to_sign`, with the signing context `utf8("pqkit/v1/signed-seal")`.
3. Seal `signature || message` as in "Sealed data", with two differences: the
   header has type `03`, and the HKDF `info` has `H(spk)` appended after
   `H(context)`. The AEAD's associated data is still `header || context`.

`H(pk)`, `H(spk)` and `H(context)` use the suite's hash over the raw key bytes
(without the suite byte) and the context bytes.

To open with the recipient's secret key, the sender's public key `spk` and
`context`: check the framing (type `03`, the suite of both keys, and long enough
to hold a signature), open as sealed data with the same two differences, split
the plaintext at the signature length of the suite, derive `pk` from the secret
key, rebuild `to_sign` and verify the signature with `spk` under every rule of the
previous section. If any step fails, no part of the plaintext may be released,
and the failure must be reported as one error that does not say which step failed.

What this binds, and why:

- The signature covers `H(pk)`, so the recipient cannot seal the signed message to
  someone else as if the sender had written to that person, and `H(context)`, so it
  cannot be moved to another context.
- The key derivation covers `H(spk)`, so a blob opens only for a recipient who
  names the right sender, and the type `03` header keeps it apart from plain sealed
  data: neither opens as the other.
- The signing context keeps the inner signature apart from ordinary signatures: a
  signature made by `sign` is not accepted here, and the inner signature does not
  verify as an ordinary signature on `message`.

It does not hide the sender from the recipient, stop the recipient showing the
signed message to others, or prevent replay. This composition follows the usual
sign-then-encrypt advice (name the recipient in what is signed, bind the sender
to the ciphertext); it has no published proof of its own.

## Limits of version 1

- One message is processed in memory as a whole. There is no streaming mode.
- There is no password-based encryption and no sender authentication inside sealed data.
- There is no forward secrecy: a secret key that leaks opens everything ever sealed to it.
- Sealed data shows the length of the plaintext, and nothing stops an old blob or signature being presented again. Put a counter or a date in the message or the context if that matters.
- Public keys carry no proof of whose they are. Distribute them over a channel you trust.
- A system that accepts keys of both suites is as strong as the weaker one.
- A quantum attacker who recovers the classical signing key can re-make the classical half of an existing signature, giving different signature bytes for the same message. They cannot sign a new message.
- The key commitment's binding has no published proof for this exact format; it follows the UtC and HtE constructions of Bellare and Hoang and the commitment used by the AWS Encryption SDK.
- Signatures rely on SHA-512 being collision resistant.

## Test material

These files are included in the published package.

- `test/vectors.json` holds a key pair of each kind in each suite, with sealed data,
  signatures and signed and sealed data (from the signing key to the encryption
  key of the same suite) that any compatible implementation must open and verify.
- `test/reject.json` holds inputs that must be refused: sealed data, signatures,
  signed and sealed data and public keys, each with the reason. An implementation must fail on every one.
- `test/interop.test.ts` contains a second implementation of this document written
  against OpenSSL. It shares no cryptographic code with pqkit (only the base64url
  helpers) and must agree with it in both directions, in both suites. It is
  included for reading; it runs from the source repository, and only on a Node.js
  whose OpenSSL has ML-KEM and ML-DSA. It checks agreement on honest inputs only:
  OpenSSL by itself accepts some inputs this document refuses (an all-zero `t1`,
  mixed-order Ed25519 and Ed448 points, compressed and hybrid P-384 points), so
  it is not a model for the rejection rules. `test/reject.json` is.
