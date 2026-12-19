'use strict';
// SPDX-License-Identifier: Apache-2.0
//
// Two algorithms the catalogue did not have: XSalsa20 and HKDF (#303).
//
// The failure mode is false absence, not false alarm. A file that encrypts with
// `xsalsa20-poly1305` reported only the MAC half, so a CBOM built from it read
// as "this codebase uses a MAC but no stream cipher". A file that derives keys
// with `crypto.hkdfSync` reported nothing at all. Both were verified on
// xdevplatform/chat-xdk (18 XSalsa20 hits, 33 HKDF hits, 0 components) and then
// reproduced on FIBEMATE's own tree (250 hkdf hits across 65 files, 0 detected).
//
// Every recall case is paired with a negative case, because a rule that reports
// XSalsa20 for any file containing the word "salsa" -- or HKDF for a comment
// that says "not HKDF here" -- would also pass the recall half.
//
// Each case scans its own directory: a shared directory would let the previous
// test's file answer the next test's question, which is exactly the kind of
// cross-talk that makes a negative case look green for the wrong reason.
const { test, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SCAN = path.join(ROOT, 'cbom-scan.cjs');
const NODE = process.execPath;
const dirs = [];

after(() => {
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
});

function scanOne(name, text) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-salsa-'));
  dirs.push(dir);
  fs.writeFileSync(path.join(dir, name), text, 'utf8');
  const r = spawnSync(NODE, [SCAN, '--dir', dir], { encoding: 'utf8' });
  assert.strictEqual(r.status, 0, `exit=${r.status} stderr=${r.stderr}`);
  return JSON.parse(r.stdout);
}

function names(bom) {
  return bom.components.map((c) => c.name).sort();
}

function occurrences(bom, name) {
  const c = bom.components.find((x) => x.name === name);
  return c ? c.evidence.occurrences : [];
}

test('XSalsa20-Poly1305 reports both halves, not just the MAC', () => {
  const bom = scanOne('box.cjs', "const s = crypto.createCipheriv('xsalsa20-poly1305', key, nonce);\n");
  assert.ok(names(bom).includes('XSalsa20'), `got ${names(bom).join(',')}`);
  assert.ok(names(bom).includes('Poly1305'), 'the MAC half must survive the new rule');
  assert.strictEqual(occurrences(bom, 'XSalsa20').length, 1);
  assert.strictEqual(occurrences(bom, 'XSalsa20')[0].line, 1);
});

test('HKDF is seen in all three spellings, including hkdfSync', () => {
  const bom = scanOne('kdf.cjs', [
    "const a = crypto.hkdfSync('sha256', ikm, salt, info, 32);",
    "const b = 'HKDF-SHA256';",
    'const c = EVP_KDF("HKDF");',
    '',
  ].join('\n'));
  assert.ok(names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
  assert.strictEqual(occurrences(bom, 'HKDF').length, 3);
});

test('a comment that mentions HKDF is not a use', () => {
  const bom = scanOne('note.cjs', '// we deliberately do not use HKDF here\nconst x = 1;\n');
  assert.ok(!names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
});

test('ChaCha20-Poly1305 does not spawn an XSalsa20 or a second Poly1305', () => {
  const bom = scanOne('chacha.cjs', "const s = crypto.createCipheriv('chacha20-poly1305', key, nonce);\n");
  assert.ok(names(bom).includes('ChaCha20-Poly1305'), `got ${names(bom).join(',')}`);
  assert.ok(!names(bom).includes('XSalsa20'), 'chacha20 must not be read as xsalsa20');
  assert.strictEqual(occurrences(bom, 'Poly1305').length, 0, 'the AEAD name already carries its MAC');
});

test('a cipher chosen by a variable stays silent rather than guessing', () => {
  const bom = scanOne('pick.cjs', 'const c = pick();\ncrypto.createCipheriv(c, key, nonce);\n');
  assert.ok(!names(bom).includes('XSalsa20'), `got ${names(bom).join(',')}`);
  assert.ok(!names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
});

test('both algorithms carry metadata and resolve to a family', () => {
  const meta = JSON.parse(fs.readFileSync(path.join(ROOT, 'algo-metadata.json'), 'utf8'));
  assert.strictEqual(meta['XSalsa20'].algorithmProperties.primitive, 'stream-cipher');
  // The component name is XSalsa20, but CycloneDX 1.7's algorithmFamily enum has
  // no XSalsa20: the schema allows "Salsa20". The scanner's own schema gate
  // caught this, which is why the family is not the name.
  assert.strictEqual(meta['XSalsa20'].algorithmProperties.algorithmFamily, 'Salsa20');
  assert.strictEqual(meta['XSalsa20'].source, 'NaCl / libsodium (Bernstein 2008)');
  assert.strictEqual(meta['HKDF'].algorithmProperties.primitive, 'kdf');
  assert.strictEqual(meta['HKDF'].source, 'RFC 5869');
  const { lookup } = require(path.join(ROOT, 'algorithm-hierarchy.cjs'));
  assert.strictEqual(lookup('XSalsa20').family, 'XSalsa20');
  assert.strictEqual(lookup('HKDF').family, 'HKDF');
});
