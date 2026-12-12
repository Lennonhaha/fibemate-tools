// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  observe, render, loadIntel, buildCatalogRules, nameAt,
} = require('../observations.cjs');

function tree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-intel-'));
  for (const [name, body] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, body);
  }
  return dir;
}

const byId = (r, id) => r.observations.find((o) => o.id === id);

test('a package manifest names Origami and the row cites the paper', () => {
  const dir = tree({ 'package.json': '{"dependencies":{"origami":"^1.0.0"}}\n' });
  const row = byId(observe(dir), 'ngcc-origami');
  assert.equal(row.status, 'observed');
  assert.equal(row.algorithm, 'Origami');
  assert.equal(row.source.id, '2026/2390');
  assert.equal(row.reproduced_here, false);
  assert.equal(row.evidence[0].line, 1);
});

test('a requirements.txt manifest is read, not skipped as a .txt file', () => {
  const dir = tree({ 'requirements.txt': 'vdoo==1.0\n' });
  const r = observe(dir);
  assert.equal(byId(r, 'ngcc-vdoo').status, 'observed');
  assert.equal(byId(r, 'ngcc-vdoo').source.id, '2026/2528');
});

test('a longer name containing the alias is not a hit', () => {
  const dir = tree({ 'a.cfg': 'origamiish = 1\nvdoo2 = 2\n' });
  const r = observe(dir);
  assert.equal(byId(r, 'ngcc-origami').status, 'not-observed');
  assert.equal(byId(r, 'ngcc-vdoo').status, 'not-observed');
});

test('a comment line never produces evidence for a catalog row', () => {
  const dir = tree({ 'a.cfg': '# origami is named here\n' });
  assert.equal(byId(observe(dir), 'ngcc-origami').status, 'not-observed');
});

test('an excluded alias is reported as excluded, not as a use', () => {
  const dir = tree({ 'a.cfg': 'skip: -origami\n' });
  const row = byId(observe(dir), 'ngcc-origami');
  assert.equal(row.status, 'not-observed');
  assert.equal(row.excluded[0].token, 'origami');
});

test('P-256 carries every dated constraint that names it', () => {
  const dir = tree({ 'openssl.cnf': 'curve = prime256v1\n' });
  const row = byId(observe(dir), 'curve-p256');
  assert.equal(row.status, 'observed');
  const ids = row.constraints.map((c) => c.id).sort();
  assert.deepEqual(ids, ['chrome-p256-ca-2027', 'cnsa2-acquisition-2027', 'nist-ir8547-2030']);
  assert.equal(row.constraints.find((c) => c.id === 'chrome-p256-ca-2027').date, '2027-03-15');
});

test('P-384 is observed without inheriting the P-256 constraints', () => {
  const dir = tree({ 'a.conf': 'Curves = P-384:P-521\n' });
  const r = observe(dir);
  const row = byId(r, 'curve-p384-p521');
  assert.equal(row.status, 'observed');
  assert.equal(row.constraints.length, 0);
  assert.ok(row.note.includes('not a post-quantum answer'));
  assert.equal(byId(r, 'curve-p256').status, 'not-observed');
});

test('an empty tree leaves every catalog row unclear', () => {
  const dir = tree({});
  const r = observe(dir);
  assert.ok(r.observations.every((o) => o.status === 'unclear'));
});

test('render prints the cost as an unreproduced author claim', () => {
  const dir = tree({ 'go.mod': 'require example.com/origami v1.0.0\n' });
  const text = render(observe(dir));
  assert.ok(text.includes('cost (authors, not reproduced):'));
  assert.ok(text.includes('eprint 2026/2390'));
});

test('render prints a constraint with its scope and date', () => {
  const dir = tree({ 'a.cnf': 'group = secp256r1\n' });
  const text = render(observe(dir));
  assert.ok(text.includes('constraint chrome-p256-ca-2027 (2027-03-15):'));
  assert.ok(text.includes('scope: U.S. National Security Systems procurement'));
});

test('a missing data directory yields no catalog rows instead of throwing', () => {
  const intel = loadIntel(path.join(os.tmpdir(), 'obs-no-such-data-xyz'));
  assert.deepEqual(intel, { entries: [], constraints: [] });
  assert.deepEqual(buildCatalogRules(intel).map((r) => r.id), ['curve-p256', 'curve-p384-p521']);
});

test('nameAt is case-insensitive but boundary-strict', () => {
  assert.equal(nameAt('Requires ORIGAMI', 'origami'), true);
  assert.equal(nameAt('origami_extra', 'origami'), false);
  assert.equal(nameAt('p-256', 'P-256'), true);
  assert.equal(nameAt('p-2560', 'P-256'), false);
});

// The contract below exists so the boundaries cannot quietly disappear. A
// deleted "authors, not reproduced", a VDOO id edited back to a different
// paper, or a constraint promoted to a conclusion all turn these red.
const DATA = path.join(__dirname, '..', 'data');

function intelJson(name) {
  return JSON.parse(fs.readFileSync(path.join(DATA, name), 'utf8'));
}

test('NGCC index keeps both papers pinned by id, not by prose', () => {
  const ids = intelJson('ngcc-attack-index.json').entries.map((e) => e.source.id).sort();
  assert.deepEqual(ids, ['2026/2390', '2026/2528']);
});

test('every NGCC entry states an estimate, a boundary, and not-reproduced', () => {
  for (const e of intelJson('ngcc-attack-index.json').entries) {
    assert.equal(e.reproduced_here, false, e.id);
    assert.ok(e.cost_claim, e.id);
    assert.match(e.cost_claim, /estimate|About the cost/, e.id);
    assert.ok(e.boundary && e.boundary.length > 40, e.id);
    assert.match(e.boundary, /only|no claim|Estimate only/, e.id);
  }
});

test('render prints a boundary line for every catalog row it cites', () => {
  const dir = tree({ 'go.mod': 'require example.com/origami v1.0.0\n', 'requirements.txt': 'vdoo==1.0\n' });
  const text = render(observe(dir));
  assert.equal((text.match(/boundary: /g) || []).length, 2);
  assert.ok(text.includes('2^379'));
  assert.ok(text.includes('0.0107'));
});

test('not-observed rows carry the "not the same as unused" hint', () => {
  const row = byId(observe(tree({ 'a.cfg': 'x = 1\n' })), 'ngcc-origami');
  assert.equal(row.status, 'not-observed');
  assert.match(row.hint, /does not mean the algorithm is unused or disabled/);
  assert.ok(render(observe(tree({ 'a.cfg': 'x = 1\n' }))).includes('hint: Not found in the files read'));
});

test('the Chrome rule is pinned as operator-confirmed with three dates', () => {
  const c = intelJson('policy-constraints.json').constraints.find((x) => x.id === 'chrome-p256-ca-2027');
  assert.match(c.evidence_level, /^official/);
  assert.match(c.source, /blog\.cloudflare\.com\/pq-your-domain/);
  assert.match(c.basis, /2027-01-15/);
  assert.match(c.basis, /2027-02-23/);
  assert.match(c.basis, /2027-03-15/);
  assert.match(c.applies_to, /CA signing certificates/);
  assert.match(c.applies_to, /not leaf certificates/);
  assert.match(c.roadmap_note, /Mozilla .*roadmap, not a deadline/);
});

test('constraint render prints applies-to, evidence level and roadmap', () => {
  const text = render(observe(tree({ 'a.cnf': 'group = secp256r1\n' })));
  assert.ok(text.includes('applies to: CA signing certificates (not leaf certificates)'));
  assert.ok(text.includes('evidence: official (operator blog)'));
  assert.ok(text.includes('roadmap: The 2027-03-15 date is a binding deadline'));
});
