// Adds any blob missing from test/vectors.json, using the keys already in it.
// Existing blobs are never replaced: they are what "still reads old data" is tested against.
// Run after `npm run build`: node scripts/make-vectors.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { seal, sealSigned, sign, toBase64Url } from '../dist/index.js';

const path = new URL('../test/vectors.json', import.meta.url);
const vectors = JSON.parse(readFileSync(path, 'utf8'));
const { message, context } = vectors;
for (const set of [vectors, vectors.high]) {
  const { encryption, signing } = set;
  encryption.sealed ??= toBase64Url(seal(message, encryption.publicKey));
  encryption.sealedWithContext ??= toBase64Url(seal(message, encryption.publicKey, { context }));
  signing.signature ??= toBase64Url(sign(message, signing.secretKey));
  signing.signatureWithContext ??= toBase64Url(sign(message, signing.secretKey, { context }));
  set.signedSealed ??= {};
  set.signedSealed.blob ??= toBase64Url(sealSigned(message, encryption.publicKey, signing.secretKey));
  set.signedSealed.blobWithContext ??= toBase64Url(sealSigned(message, encryption.publicKey, signing.secretKey, { context }));
}
const { high, ...rest } = vectors;
writeFileSync(path, `${JSON.stringify({ ...rest, high }, null, 2)}\n`);
