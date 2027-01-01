'use strict';
// SPDX-License-Identifier: Apache-2.0
//
// #307: hand-written HKDF implementations were invisible.
//
// The 0.3.6 rule matched `\bhkdf(?:sync)?\b`. That boundary cannot be crossed
// by a suffix, so `hkdfExtract`, `hkdfExpand` and `hkdf_extract` -- the names a
// local implementation actually uses -- never matched, and the three FIBEMATE
// files in the issue reported no HKDF component at all. The fix widens the
// match to the whole identifier; the lookbehind keeps a longer name such as
// `myhkdfExtract`, `sha256hkdf` or `my_hkdfX` from being read as the algorithm
// (`_` is an identifier character, matching the XSalsa20 lookbehind).
//
// Each case scans its own directory: a shared directory would let one case's
// file answer the next case's question. Recall cases are paired with negative
// cases, because a rule that reports HKDF for any occurrence of the letters
// would also pass the recall half.
const { test } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SCAN = path.join(ROOT, 'cbom-scan.cjs');
const FIX = path.join(ROOT, 'fixtures', 'hkdf-identifiers');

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

test('#307: a file that declares and calls hkdfExtract reports HKDF', () => {
  const bom = scanDir(path.join(FIX, 'declared-and-called'));
  assert.ok(names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
  const occ = occurrences(bom, 'HKDF');
  assert.ok(occ.length >= 1, 'at least one occurrence');
  const locals = occ.map((o) => o.line);
  assert.ok(Math.max(...locals) >= 12, 'the call site is reported, not only the declaration: ' + locals);
  assert.ok(Math.min(...locals) >= 1 && Math.max(...locals) <= 16, 'lines are inside the file: ' + locals);
});

test('#307: a file that only calls hkdfExtract reports HKDF (no declaration to suppress)', () => {
  const bom = scanDir(path.join(FIX, 'call-only-camel'));
  assert.ok(names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
  const occ = occurrences(bom, 'HKDF');
  assert.deepStrictEqual(occ.map((o) => o.line).sort((a, b) => a - b), [4, 5]);
  assert.deepStrictEqual([...new Set(occ.map((o) => o.symbol))].sort(), ['hkdfExpand', 'hkdfExtract']);
});

test('#307: the snake_case spelling is the same gap, and is closed by the same rule', () => {
  const bom = scanDir(path.join(FIX, 'call-only-snake'));
  assert.ok(names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
  assert.deepStrictEqual(occurrences(bom, 'HKDF').map((o) => o.line).sort((a, b) => a - b), [4, 5]);
});

test('the lookbehind keeps a letter-, digit- or underscore-prefixed name from counting as HKDF', () => {
  const bom = scanDir(path.join(FIX, 'negative'));
  assert.ok(!names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
  assert.deepStrictEqual(names(bom), [], 'the negative fixture should report no components at all');
});

test('recall unchanged: hkdf(), hkdfSync() and the HKDF-SHA256 string still report', () => {
  const dir = path.join(FIX, 'recall');
  const bom = scanDir(dir);
  assert.ok(names(bom).includes('HKDF'), `got ${names(bom).join(',')}`);
  assert.deepStrictEqual(occurrences(bom, 'HKDF').map((o) => o.line).sort((a, b) => a - b), [4, 5, 6]);
});
