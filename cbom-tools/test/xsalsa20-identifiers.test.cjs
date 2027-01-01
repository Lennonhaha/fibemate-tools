'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// #315: XSalsa20 matched only the bare stem `\bxsalsa20\b`, so compound
// identifiers -- the names libsodium/tweetnacl wrappers actually use -- were
// invisible. The fix matches the whole identifier while a lookbehind rejects
// names that merely end with the stem (`myxsalsa20Wrapper`, `sha256xsalsa20mix`,
// `my_xsalsa20Wrapper`; underscore is an identifier prefix character too).
//
// Every suppression case is paired with a recall case, because a rule that
// turned the scanner off would also pass the negative half.
const { test } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SCAN = path.join(ROOT, 'cbom-scan.cjs');
const FIX = path.join(ROOT, 'fixtures', 'xsalsa20-identifiers');

function scanDir(dir) {
  const r = spawnSync(process.execPath, [SCAN, '--dir', dir], { encoding: 'utf8', maxBuffer: 16 << 20 });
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

test('#315: compound identifiers report XSalsa20, with the identifier as symbol and the real line', () => {
  const bom = scanDir(path.join(FIX, 'recall'));
  assert.ok(names(bom).includes('XSalsa20'), `got ${names(bom).join(',')}`);
  const occ = occurrences(bom, 'XSalsa20')
    .filter((o) => o.location.endsWith('compound.js'))
    .map((o) => ({ line: o.line, symbol: o.symbol }))
    .sort((a, b) => a.line - b.line);
  assert.deepStrictEqual(occ, [
    { line: 6, symbol: 'xsalsa20Encrypt' },
    { line: 7, symbol: 'xsalsa20_poly1305_open' },
  ]);
});

test('#315: prefixed identifiers stay uncounted (paired with the compound recall case)', () => {
  const recall = scanDir(path.join(FIX, 'recall'));
  assert.ok(names(recall).includes('XSalsa20'), 'recall control must report XSalsa20');

  const bom = scanDir(path.join(FIX, 'negative-prefixed'));
  assert.ok(!names(bom).includes('XSalsa20'), `prefixed names must not count: ${names(bom).join(',')}`);
  assert.deepStrictEqual(names(bom), [], 'the negative fixture should report no components at all');
});

test('#315: underscore-prefixed identifiers stay uncounted (paired with the compound recall case)', () => {
  const recall = scanDir(path.join(FIX, 'recall'));
  assert.ok(names(recall).includes('XSalsa20'), 'recall control must report XSalsa20');

  const bom = scanDir(path.join(FIX, 'negative-prefixed'));
  assert.ok(!names(bom).includes('XSalsa20'), `underscore-prefixed names must not count: ${names(bom).join(',')}`);
  assert.deepStrictEqual(names(bom), [], 'the negative fixture should report no components at all');
});

test('#315: a comment-only mention is suppressed while bare spellings still report', () => {
  const bom = scanDir(path.join(FIX, 'negative-prose'));
  assert.ok(!names(bom).includes('XSalsa20'), `comment text must not count: ${names(bom).join(',')}`);

  const recall = scanDir(path.join(FIX, 'recall'));
  assert.ok(names(recall).includes('XSalsa20'), 'recall control must report XSalsa20');
  assert.ok(names(recall).includes('Poly1305'), 'xsalsa20-poly1305 still reports both halves');
  const spellings = occurrences(recall, 'XSalsa20')
    .filter((o) => o.location.endsWith('spellings.js'))
    .sort((a, b) => a.line - b.line);
  assert.deepStrictEqual(spellings.map((o) => o.line), [5, 6, 7]);
  const poly = occurrences(recall, 'Poly1305').filter((o) => o.location.endsWith('spellings.js'));
  assert.deepStrictEqual(poly.map((o) => o.line), [6]);
});
