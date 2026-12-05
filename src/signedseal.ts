import { concatBytes } from '@noble/hashes/utils.js';
import { copyBytes, toBytes } from './encoding.js';
import { PqkitError } from './errors.js';
import { TYPE_SIGNED_SEALED, strengthOf } from './format.js';
import type { Strength } from './format.js';
import { OPEN_SIGNED_FAILED, SEAL_OVERHEAD, decodeRecipient, openWith, readContext, sealWith, suiteHash } from './seal.js';
import type { ContextOptions } from './seal.js';
import { SIGNATURE_LENGTH, decodeSigner, sign, signatureLengthOf, signerPublicKey, verify } from './sign.js';

const SIGN_CONTEXT = { context: 'pqkit/v1/signed-seal' };

export const SIGNED_SEAL_OVERHEAD: Readonly<Record<Strength, number>> = Object.freeze({
  standard: SEAL_OVERHEAD.standard + SIGNATURE_LENGTH.standard,
  high: SEAL_OVERHEAD.high + SIGNATURE_LENGTH.high,
});

// What the sender signs. Naming the recipient stops them re-sealing the signed message
// to someone else as if the sender had written to that person.
function signedBytes(suite: number, recipientPublicKey: Uint8Array, context: Uint8Array, message: Uint8Array): Uint8Array {
  const hash = suiteHash(suite);
  return concatBytes(hash(recipientPublicKey), hash(context), message);
}

function sameStrength(recipient: number, sender: number): void {
  if (recipient !== sender) {
    throw new PqkitError(`the encryption key is ${strengthOf(recipient)} strength and the signing key is ${strengthOf(sender)} strength; they must match`);
  }
}

export function sealSigned(data: Uint8Array | string, recipientPublicKey: string, senderSecretKey: string, options?: ContextOptions | null): Uint8Array {
  const message = toBytes(data, 'data');
  const recipient = decodeRecipient(recipientPublicKey);
  const sender = signerPublicKey(senderSecretKey);
  sameStrength(recipient.suite, sender.suite);
  const context = readContext(options);
  const toSign = signedBytes(recipient.suite, recipient.bytes, context, message);
  const signature = sign(toSign, senderSecretKey, SIGN_CONTEXT);
  toSign.fill(0);
  const inner = concatBytes(signature, message);
  message.fill(0);
  // The sender's key goes into the key derivation, so the blob opens only for a
  // recipient who names the right sender.
  return sealWith(TYPE_SIGNED_SEALED, inner, recipient.suite, recipient.bytes, context, suiteHash(recipient.suite)(sender.publicKey));
}

export function openSigned(input: Uint8Array, recipientSecretKey: string, senderPublicKey: string, options?: ContextOptions | null): Uint8Array {
  if (!copyBytes(input)) throw new PqkitError('signed and sealed data must be a Uint8Array');
  const sender = decodeSigner(senderPublicKey);
  const context = readContext(options);
  const opened = openWith(
    TYPE_SIGNED_SEALED,
    input,
    recipientSecretKey,
    context,
    (suite) => {
      sameStrength(suite, sender.suite);
      return suiteHash(suite)(sender.bytes);
    },
    signatureLengthOf,
  );
  const length = signatureLengthOf(opened.suite);
  const signature = opened.plaintext.subarray(0, length);
  const message = opened.plaintext.slice(length);
  const toVerify = signedBytes(opened.suite, opened.publicKey, context, message);
  let valid = false;
  try {
    valid = verify(signature, toVerify, senderPublicKey, SIGN_CONTEXT);
  } catch {}
  toVerify.fill(0);
  opened.plaintext.fill(0);
  if (!valid) {
    message.fill(0);
    throw new PqkitError(OPEN_SIGNED_FAILED);
  }
  return message;
}
