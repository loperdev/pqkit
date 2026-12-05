#!/usr/bin/env node
// Runs pqkit in a real browser engine: the published vectors, every must-refuse vector and
// a round trip in both strengths. The page loads the built ES modules as they are, with no
// bundler. Run with: npm run test:browser   (needs Chrome, Chromium, Brave or Edge)
//
// To check another browser by hand, run with --serve and open the printed address there;
// the result is shown on the page and in its title.
import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const TYPES = { '.js': 'text/javascript', '.json': 'application/json', '.html': 'text/html; charset=utf-8' };

const PAGE = `<!doctype html><meta charset="utf-8"><title>pqkit: running</title><pre id="out">running</pre>
<script type="importmap">{ "imports": {
  "@noble/post-quantum/": "/node_modules/@noble/post-quantum/",
  "@noble/curves/": "/node_modules/@noble/curves/",
  "@noble/hashes/": "/node_modules/@noble/hashes/",
  "@noble/ciphers/": "/node_modules/@noble/ciphers/" } }</script>
<script type="module">
const out = document.getElementById('out');
const lines = [];
let failed = 0;
let cases = 0;
const check = (name, ok) => { cases++; if (!ok) { failed++; lines.push('FAIL ' + name); } };
try {
  const pqkit = await import('/dist/index.js');
  const vectors = await (await fetch('/test/vectors.json')).json();
  const reject = await (await fetch('/test/reject.json')).json();
  const refuses = (action) => { try { action(); return false; } catch (error) { return error.name === 'PqkitError'; } };
  const options = (entry) => (entry.context === undefined ? undefined : { context: entry.context });
  for (const [strength, set] of [['standard', vectors], ['high', vectors.high]]) {
    const { encryption, signing } = set;
    check(strength + ': vector opens', pqkit.bytesToString(pqkit.open(pqkit.fromBase64Url(encryption.sealed), encryption.secretKey)) === vectors.message);
    check(strength + ': vector with context opens', pqkit.bytesToString(pqkit.open(pqkit.fromBase64Url(encryption.sealedWithContext), encryption.secretKey, { context: vectors.context })) === vectors.message);
    check(strength + ': vector verifies', pqkit.verify(pqkit.fromBase64Url(signing.signature), vectors.message, signing.publicKey) === true);
    check(strength + ': vector with context verifies', pqkit.verify(pqkit.fromBase64Url(signing.signatureWithContext), vectors.message, signing.publicKey, { context: vectors.context }) === true);
    check(strength + ': signed and sealed vector opens', pqkit.bytesToString(pqkit.openSigned(pqkit.fromBase64Url(set.signedSealed.blobWithContext), encryption.secretKey, signing.publicKey, { context: vectors.context })) === vectors.message);
    const keys = pqkit.generateEncryptionKeys({ strength });
    const signer = pqkit.generateSigningKeys({ strength });
    const text = String.fromCharCode(0xfeff) + 'browser ' + String.fromCharCode(0x2713) + ' ' + strength;
    const sealed = pqkit.seal(text, keys.publicKey, { context: 'tab' });
    check(strength + ': round trip', pqkit.bytesToString(pqkit.open(sealed, keys.secretKey, { context: 'tab' })) === text);
    check(strength + ': sealed size', sealed.length === new TextEncoder().encode(text).length + pqkit.SEAL_OVERHEAD[strength]);
    const signature = pqkit.sign(text, signer.secretKey);
    check(strength + ': sign and verify', pqkit.verify(signature, text, signer.publicKey) === true && pqkit.verify(signature, text + '!', signer.publicKey) === false);
    check(strength + ': signature size', signature.length === pqkit.SIGNATURE_LENGTH[strength]);
  }
  for (const entry of reject.open) check('must not open, suite ' + entry.suite + ': ' + entry.why, refuses(() => pqkit.open(pqkit.fromBase64Url(entry.sealed), entry.secretKey, options(entry))));
  for (const entry of reject.openSigned) check('must not open signed, suite ' + entry.suite + ': ' + entry.why, refuses(() => pqkit.openSigned(pqkit.fromBase64Url(entry.sealed), entry.secretKey, entry.senderPublicKey, options(entry))));
  for (const entry of reject.seal) check('must not seal, suite ' + entry.suite + ': ' + entry.why, refuses(() => pqkit.seal('x', entry.publicKey)));
  for (const entry of reject.verify) {
    let accepted = false;
    try { accepted = pqkit.verify(pqkit.fromBase64Url(entry.signature), entry.message, entry.publicKey, options(entry)); } catch (error) { accepted = error.name !== 'PqkitError'; }
    check('must not verify, suite ' + entry.suite + ': ' + entry.why, accepted === false);
  }
  lines.unshift((failed ? 'FAILED ' + failed + ' of ' : 'PASS ') + cases + ' checks | ' + navigator.userAgent);
} catch (error) {
  failed++;
  lines.unshift('CRASH ' + error.name + ': ' + error.message);
}
document.title = 'pqkit: ' + lines[0].slice(0, 60);
out.textContent = lines.join(String.fromCharCode(10));
out.dataset.done = failed ? 'failed' : 'passed';
</script>`;

const server = createServer((request, response) => {
  const path = normalize(decodeURIComponent(new URL(request.url ?? '/', 'http://x').pathname));
  if (path === '/') {
    response.writeHead(200, { 'content-type': TYPES['.html'] }).end(PAGE);
    return;
  }
  const file = join(root, path);
  const allowed = ['/dist/', '/node_modules/@noble/', '/test/vectors.json', '/test/reject.json'].some((prefix) => path.startsWith(prefix));
  if (!allowed || !file.startsWith(root) || !existsSync(file)) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' }).end(readFileSync(file));
});

const BROWSERS = [
  process.env.PQKIT_BROWSER,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
  '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].filter((path) => path && existsSync(path));

server.listen(0, '127.0.0.1', () => {
  const address = `http://127.0.0.1:${server.address().port}/`;
  if (process.argv.includes('--serve')) {
    console.log(`Open ${address} in the browser you want to check. Ctrl-C to stop.`);
    return;
  }
  if (BROWSERS.length === 0) {
    console.error('No Chromium-based browser found. Set PQKIT_BROWSER to its path, or use --serve.');
    server.close();
    process.exitCode = 2;
    return;
  }
  execFile(BROWSERS[0], ['--headless=new', '--disable-gpu', '--virtual-time-budget=120000', '--dump-dom', address], { maxBuffer: 1 << 24, timeout: 180_000 }, (error, stdout) => {
    server.close();
    const text = /<pre id="out"[^>]*>([\s\S]*?)<\/pre>/.exec(stdout)?.[1]?.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>') ?? `no result (${error?.message ?? 'page did not finish'})`;
    console.log(text);
    process.exitCode = /data-done="passed"/.test(stdout) ? 0 : 1;
  });
});
