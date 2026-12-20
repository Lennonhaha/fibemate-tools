'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// #308: a generic type parameter named DSA is not the DSA algorithm.
//
// The bare rule is `(?<![-\w])dsa\b`. The lookbehind keeps ML-DSA and SLH-DSA
// out, but `<` is neither a hyphen nor a word character, so `TRet<DSA>` — a
// file's own generic alias for a signature scheme — reported classic DSA. On
// the fibemate tree that produced four false occurrences inside an ML-DSA
// implementation.
//
// Two directions have to hold, and each can fail on its own:
//
//   suppression -> a type argument list produces no DSA component
//   recall      -> a string literal, DSA_sign(, DSA_generate_parameters_ex(
//                  and a comparison still report, at the right line
//
// The suppression cases are paired with recall cases for the reason
// false-positive.test.cjs gives: a suite that only checks suppression passes
// by turning the scanner off.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SCAN = path.join(ROOT, 'cbom-scan.cjs');
const GENERIC = path.join(ROOT, 'fixtures', 'dsa-type-argument', 'generic');
const USES = path.join(ROOT, 'fixtures', 'dsa-type-argument', 'uses');
const NODE = process.execPath;

let tmp;
before(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-dsa-'));
});
after(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

function scan(dir) {
  const r = spawnSync(NODE, [SCAN, '--dir', dir], { encoding: 'utf-8' });
  assert.strictEqual(r.status, 0, `exit=${r.status} stderr=${r.stderr}`);
  return JSON.parse(r.stdout);
}

function linesOf(bom, name) {
  const c = bom.components.find((x) => x.name === name);
  if (!c) return [];
  return (c.evidence.occurrences || []).map((o) => o.line).sort((a, b) => a - b);
}

function mk(name, files) {
  const dir = path.join(tmp, name);
  fs.mkdirSync(dir, { recursive: true });
  for (const [file, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, file), content, 'utf8');
  }
  return dir;
}

// ── suppression ─────────────────────────────────────────────────────

test('generic fixture: DSA only as a type argument produces no component', () => {
  const bom = scan(GENERIC);
  assert.deepStrictEqual(bom.components.map((c) => c.name), []);
});

test('nested and multi-argument type lists stay silent', () => {
  const dir = mk('nested', {
    'n.ts': [
      'const a: Box<DSA> = null;',
      'const b: Map<string, DSA> = null;',
      'const c: Outer<Inner<DSA>> = null;',
      'type T<X extends IAlgorithm<DSA>> = X;',
      'const d: Ret<DSA[]> = null;',
      '',
    ].join('\n'),
  });
  assert.deepStrictEqual(linesOf(scan(dir), 'DSA'), []);
});

// ── recall ──────────────────────────────────────────────────────────

test('real DSA uses still report, at their lines', () => {
  const bom = scan(USES);
  assert.deepStrictEqual(linesOf(bom, 'DSA'), [3, 4, 5, 6, 7]);
});

test('a string literal and a comparison are not type arguments', () => {
  const dir = mk('recall', {
    'r.cjs': [
      "const s = crypto.createSign('DSA');",
      'if (a < DSA && b) { use(); }',
      'const t = "DSA";',
      '',
    ].join('\n'),
  });
  assert.deepStrictEqual(linesOf(scan(dir), 'DSA'), [1, 2, 3]);
});

// ── the shapes must be distinguishable ──────────────────────────────

test('a type argument in one file does not silence a use in another', () => {
  const dir = mk('mixed', {
    'a.ts': 'const x: Ret<DSA> = null;\n',
    'b.cjs': "const s = crypto.createSign('DSA');\n",
  });
  assert.deepStrictEqual(linesOf(scan(dir), 'DSA'), [1]);
});
