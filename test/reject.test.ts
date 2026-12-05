import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { PqkitError, fromBase64Url, open, openSigned, seal, verify } from '../src/index.js';

// test/reject.json lists inputs that every implementation of SPEC.md must refuse. It is
// published with the package so that other implementations can run the same cases.
const cases = JSON.parse(readFileSync(new URL('./reject.json', import.meta.url), 'utf8'));
const options = (entry: { context?: string }) => (entry.context === undefined ? undefined : { context: entry.context });

describe('inputs that must be refused', () => {
  it('has cases for both suites', () => {
    for (const list of [cases.open, cases.verify, cases.seal, cases.openSigned]) {
      expect(list.filter((entry: { suite: number }) => entry.suite === 1).length).toBeGreaterThan(8);
      expect(list.filter((entry: { suite: number }) => entry.suite === 2).length).toBeGreaterThan(8);
    }
  });

  it('never opens them', () => {
    for (const entry of cases.open) {
      expect(() => open(fromBase64Url(entry.sealed), entry.secretKey, options(entry)), `suite ${entry.suite}: ${entry.why}`).toThrow(PqkitError);
    }
  });

  it('never verifies them', () => {
    for (const entry of cases.verify) {
      let accepted = false;
      try {
        accepted = verify(fromBase64Url(entry.signature), entry.message, entry.publicKey, options(entry));
      } catch (error) {
        expect(error, `suite ${entry.suite}: ${entry.why}`).toBeInstanceOf(PqkitError);
      }
      expect(accepted, `suite ${entry.suite}: ${entry.why}`).toBe(false);
    }
  });

  it('never opens them as signed and sealed data', () => {
    for (const entry of cases.openSigned) {
      expect(() => openSigned(fromBase64Url(entry.sealed), entry.secretKey, entry.senderPublicKey, options(entry)), `suite ${entry.suite}: ${entry.why}`).toThrow(PqkitError);
    }
  });

  it('never seals to them', () => {
    for (const entry of cases.seal) {
      expect(() => seal('x', entry.publicKey), `suite ${entry.suite}: ${entry.why}`).toThrow(PqkitError);
    }
  });
});
