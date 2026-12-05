// Rebuilds test/reject.json from the keys and blobs in test/vectors.json.
// Run: node scripts/make-reject.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
const root = new URL('..', import.meta.url).pathname;
const vectors = JSON.parse(readFileSync(`${root}/test/vectors.json`, 'utf8'));
const b = (text) => Buffer.from(text, 'base64url');
const u = (bytes) => Buffer.from(bytes).toString('base64url');
const flip = (text, index) => { const x = b(text); x[index < 0 ? x.length + index : index] ^= 1; return u(x); };
const keyBytes = (key) => b(key.split(':')[1]);
const key = (kind, bytes) => `pqkit-v1-${kind}:${u(bytes)}`;
const out = { note: 'Inputs a compatible implementation must refuse. Keys are the throwaway keys of vectors.json. "message" and "context" are UTF-8 text.', open: [], verify: [], seal: [], openSigned: [] };

for (const [suite, set, kemCt, classical, pkM] of [[1, vectors, 1120, 64, 1184], [2, vectors.high, 1665, 114, 1568]]) {
  const { encryption, signing } = set;
  const sk = encryption.secretKey;
  const O = (why, sealed, extra = {}) => out.open.push({ suite, why, secretKey: sk, sealed, ...extra });
  const sealed = b(encryption.sealed);
  O('last byte of the authentication tag changed', flip(encryption.sealed, -1));
  O('first byte of the encrypted body changed', flip(encryption.sealed, 6 + kemCt + 32));
  O('first byte of the key commitment changed', flip(encryption.sealed, 6 + kemCt));
  O('last byte of the key commitment changed', flip(encryption.sealed, 6 + kemCt + 31));
  O('key commitment removed', u(Buffer.concat([sealed.subarray(0, 6 + kemCt), sealed.subarray(6 + kemCt + 32)])));
  O('key commitment taken from a blob sealed with a context', u(Buffer.concat([sealed.subarray(0, 6 + kemCt), b(encryption.sealedWithContext).subarray(6 + kemCt, 6 + kemCt + 32), sealed.subarray(6 + kemCt + 32)])));
  O('first byte of the ML-KEM ciphertext changed', flip(encryption.sealed, 6));
  O('last byte of the classical ciphertext changed', flip(encryption.sealed, 6 + kemCt - 1));
  O('one byte removed from the end', u(sealed.subarray(0, -1)));
  O('one byte added at the end', u(Buffer.concat([sealed, Buffer.from([0])])));
  O('shorter than header, ciphertext, commitment and tag', u(sealed.subarray(0, 6 + kemCt + 32 + 15)));
  O('type byte says signature', u(Buffer.concat([sealed.subarray(0, 4), Buffer.from([2]), sealed.subarray(5)])));
  O('suite byte does not match the key', u(Buffer.concat([sealed.subarray(0, 5), Buffer.from([suite === 1 ? 2 : 1]), sealed.subarray(6)])));
  O('unknown format version', u(Buffer.concat([sealed.subarray(0, 3), Buffer.from([2]), sealed.subarray(4)])));
  O('sealed with a context, opened without one', encryption.sealedWithContext);
  O('sealed without a context, opened with one', encryption.sealed, { context: vectors.context });
  O('sealed with a context, opened with another', encryption.sealedWithContext, { context: `${vectors.context}!` });
  O('a signing secret key used to open', encryption.sealed, { secretKey: signing.secretKey });
  O('a public key used to open', encryption.sealed, { secretKey: encryption.publicKey });
  const zeroClassical = Buffer.from(sealed);
  zeroClassical.fill(0, 6 + kemCt - (suite === 1 ? 32 : 97), 6 + kemCt);
  O(suite === 1 ? 'X25519 part of the ciphertext is the all-zero point' : 'P-384 part of the ciphertext is not a point', u(zeroClassical));
  if (suite === 2) {
    const hybrid = Buffer.from(sealed);
    hybrid[6 + 1568] = 6 | (hybrid[6 + kemCt - 1] & 1);
    O('P-384 part of the ciphertext uses the hybrid point encoding', u(hybrid));
  }

  const pk = signing.publicKey;
  const V = (why, signature, extra = {}) => out.verify.push({ suite, why, publicKey: pk, message: vectors.message, signature, ...extra });
  const sig = b(signing.signature);
  const other = b(signing.signatureWithContext);
  V('one bit changed in the classical signature', flip(signing.signature, 6));
  V('one bit changed in the S half of the classical signature', flip(signing.signature, 6 + classical - 2));
  V('one bit changed at the start of the ML-DSA signature', flip(signing.signature, 6 + classical));
  V('one bit changed at the end of the ML-DSA signature', flip(signing.signature, -1));
  V('classical signature all zero', u(Buffer.concat([sig.subarray(0, 6), Buffer.alloc(classical), sig.subarray(6 + classical)])));
  V('ML-DSA signature all zero', u(Buffer.concat([sig.subarray(0, 6 + classical), Buffer.alloc(sig.length - 6 - classical)])));
  V('classical half from a signature made with another context', u(Buffer.concat([sig.subarray(0, 6), other.subarray(6, 6 + classical), sig.subarray(6 + classical)])));
  V('ML-DSA half from a signature made with another context', u(Buffer.concat([sig.subarray(0, 6 + classical), other.subarray(6 + classical)])));
  {
    const [curve, lattice, hash, seedLength] = suite === 1 ? [ed25519, ml_dsa65, sha256, 32] : [ed448, ml_dsa87, sha512, 57];
    const seeds = keyBytes(signing.secretKey).subarray(1);
    const toSign = Buffer.concat([Buffer.from('pqkit/v1/sign'), sig.subarray(0, 6), Buffer.from([0]), hash(keyBytes(pk).subarray(1)), sha512(Buffer.from(vectors.message))]);
    const plain = lattice.sign(toSign, lattice.keygen(seeds.subarray(seedLength)).secretKey);
    V('ML-DSA half made with an empty ML-DSA context string', u(Buffer.concat([sig.subarray(0, 6), curve.sign(toSign, seeds.subarray(0, seedLength)), plain])));
  }
  V('one byte removed from the end', u(sig.subarray(0, -1)));
  V('one byte added at the end', u(Buffer.concat([sig, Buffer.from([0])])));
  V('type byte says sealed data', u(Buffer.concat([sig.subarray(0, 4), Buffer.from([1]), sig.subarray(5)])));
  V('suite byte does not match the key', u(Buffer.concat([sig.subarray(0, 5), Buffer.from([suite === 1 ? 2 : 1]), sig.subarray(6)])));
  V('signed without a context, verified with one', signing.signature, { context: vectors.context });
  V('signed with a context, verified without one', signing.signatureWithContext);
  V('message differs by one character', signing.signature, { message: `${vectors.message}.` });
  V('message is empty', signing.signature, { message: '' });
  V('an encryption public key used to verify', signing.signature, { publicKey: encryption.publicKey });
  const raw = keyBytes(pk);
  const classicalKey = suite === 1 ? 32 : 57;
  const zeroT1 = Buffer.from(raw); zeroT1.fill(0, 1 + classicalKey + 32);
  V('ML-DSA public key with an all-zero t1', signing.signature, { publicKey: key('sig-pub', zeroT1) });
  const identity = Buffer.from(raw); identity.fill(0, 1, 1 + classicalKey); identity[1] = 1;
  V('classical public key is the identity point', signing.signature, { publicKey: key('sig-pub', identity) });
  V('public key with one byte removed', signing.signature, { publicKey: key('sig-pub', raw.subarray(0, -1)) });
  V('public key text with base64 padding', signing.signature, { publicKey: `${pk}=` });

  {
    const { blob, blobWithContext } = set.signedSealed;
    const bytes = b(blob);
    const signatureStart = 6 + kemCt + 32;
    const G = (why, sealed, extra = {}) => out.openSigned.push({ suite, why, secretKey: sk, senderPublicKey: pk, sealed, ...extra });
    G('last byte of the authentication tag changed', flip(blob, -1));
    G('first byte of the key commitment changed', flip(blob, 6 + kemCt));
    G('first byte of the encrypted signature changed', flip(blob, signatureStart));
    G('one byte removed from the end', u(bytes.subarray(0, -1)));
    G('cut inside the signature', u(bytes.subarray(0, signatureStart + 100)));
    G('type byte says plain sealed data', u(Buffer.concat([bytes.subarray(0, 4), Buffer.from([1]), bytes.subarray(5)])));
    G('sealed with a context, opened without one', blobWithContext);
    G('sealed without a context, opened with one', blob, { context: vectors.context });
    G('the sender is someone else', blob, { senderPublicKey: (suite === 1 ? vectors.high : vectors).signing.publicKey });
    G('plain sealed data given as signed and sealed', encryption.sealed);
    G('an encryption public key given as the sender', blob, { senderPublicKey: encryption.publicKey });
    G('a signing secret key used to open', blob, { secretKey: signing.secretKey });
    out.open.push({ suite, why: 'signed and sealed data given to plain open', secretKey: sk, sealed: blob });
  }

  const encRaw = keyBytes(encryption.publicKey);
  const S = (why, publicKey) => out.seal.push({ suite, why, publicKey });
  const zeroVector = Buffer.from(encRaw); zeroVector.fill(0, 1, 1 + pkM - 32);
  S('ML-KEM vector is all zero', key('enc-pub', zeroVector));
  const big = Buffer.from(encRaw); big[1] = 0xff; big[2] = 0xff;
  S('ML-KEM coefficient not below the modulus', key('enc-pub', big));
  const badClassical = Buffer.from(encRaw); badClassical.fill(0, 1 + pkM);
  S(suite === 1 ? 'X25519 public key is the all-zero point' : 'P-384 public key is not a point', key('enc-pub', badClassical));
  if (suite === 2) {
    const compressed = Buffer.from(encRaw); compressed[1 + pkM] = 2 | (compressed[compressed.length - 1] & 1);
    S('P-384 public key does not start with 04', key('enc-pub', compressed));
  }
  S('one byte removed', key('enc-pub', encRaw.subarray(0, -1)));
  S('one byte added', key('enc-pub', Buffer.concat([encRaw, Buffer.from([0])])));
  S('suite byte is unknown', key('enc-pub', Buffer.concat([Buffer.from([3]), encRaw.subarray(1)])));
  S('a signing public key', signing.publicKey);
  S('a secret key', encryption.secretKey);
  S('key text with a byte-order mark', `﻿${encryption.publicKey}`);
}
writeFileSync(`${root}/test/reject.json`, `${JSON.stringify(out, null, 1)}\n`);
console.log(out.open.length, out.verify.length, out.seal.length, out.openSigned.length);
