// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

/**
 * One fact, one file.
 *
 * cbom-compliance and observations describe the same dated rules to two
 * different audiences. Before this test they each carried a copy, which is how
 * a date gets fixed in one view and stays wrong in the other. The assertions
 * below compare each view's output against data/policy-constraints.json itself,
 * so editing the JSON alone is enough and re-inlining a copy turns this red.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const DATA = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'policy-constraints.json'), 'utf8'));
const { EXTERNAL_CONSTRAINTS, loadPolicyConstraints } = require('../cbom-compliance.cjs');
const { observe } = require('../observations.cjs');

const chrome = DATA.constraints.find((c) => c.id === 'chrome-p256-ca-2027');

test('the CBOM view takes title, evidence and basis from the shared JSON', () => {
  const rule = EXTERNAL_CONSTRAINTS.find((r) => r.id === 'CERT-TRUST-2027');
  assert.ok(rule, 'compliance label for the shared rule');
  assert.equal(rule.title, chrome.title);
  assert.equal(rule.evidence, chrome.evidence);
  assert.equal(rule.basis, chrome.basis);
  assert.equal(rule.notConcluded, chrome.not_concluded);
});

test('the file-level view takes the date and summary from the same JSON', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-ss-'));
  fs.writeFileSync(path.join(dir, 'openssl.cnf'), 'group = secp256r1\n');
  const row = observe(dir).observations.find((o) => o.id === 'curve-p256');
  const rule = row.constraints.find((c) => c.id === 'chrome-p256-ca-2027');
  assert.ok(rule, 'observations label for the shared rule');
  assert.equal(rule.date, chrome.date);
  assert.equal(rule.summary, chrome.summary);
});

test('every consumer label resolves to a distinct rule id, and every rule has an owner', () => {  const seen = new Set();
  for (const c of DATA.constraints) {
    assert.ok(Array.isArray(c.consumers) && c.consumers.length > 0, c.id + ' has consumers');
    for (const view of c.consumers) {
      const label = (c.ids && c.ids[view]) || c.id;
      const key = view + ':' + label;
      assert.ok(!seen.has(key), 'duplicate ' + key);
      seen.add(key);
    }
  }
  assert.ok(DATA.constraints.every((c) => c.basis && c.not_concluded), 'each rule states basis and non-conclusion');
});

test('a missing or malformed constraint file fails loudly instead of silently matching nothing', () => {
  assert.throws(() => loadPolicyConstraints(path.join(os.tmpdir(), 'no-such-policy-file.json')), /cannot read/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-bad-'));
  const noArray = path.join(dir, 'no-array.json');
  fs.writeFileSync(noArray, '{"constraints":{"chrome":1}}', 'utf8');
  assert.throws(() => loadPolicyConstraints(noArray), /missing constraints\[\]/);
  const good = loadPolicyConstraints();
  assert.ok(Array.isArray(good) && good.length >= 5);
});
