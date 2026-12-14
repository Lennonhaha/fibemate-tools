// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

// Tests for observations.cjs.
//
// The rule under test is not "can it find a string". It is "does it refuse to
// turn silence into a verdict". So the cases that matter most are the ones
// where the token is present but is not in force: commented out, excluded with
// `-`/`!`, or sitting on a directive that has nothing to do with the question.
// Each of those would be a false positive if the reader matched substrings, and
// a false "enabled" is the kind of error an inventory must not make.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  observe,
  render,
  isConfigCandidate,
  evidenceInFile,
  readCandidate,
  walk,
  RULES,
} = require('../observations.cjs');

const CLI = path.join(__dirname, '..', 'observations.cjs');

function tree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

function byId(result, id) {
  return result.observations.find((o) => o.id === id);
}

test('an OpenSSL group line is reported with its file and line', () => {
  const dir = tree({ 'openssl.cnf': 'openssl_conf = default\n\n[default]\nGroups = X25519MLKEM768:X25519\n' });
  const r = byId(observe(dir), 'hybrid-tls-group');
  assert.equal(r.status, 'observed');
  assert.equal(r.evidence.length, 1);
  assert.equal(r.evidence[0].line, 4);
  assert.equal(r.evidence[0].key, null);
});

test('a Go CurveID is reported as TLS configuration', () => {
  const dir = tree({ 'src/tls.go': 'var prefs = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}\n' });
  const r = byId(observe(dir), 'hybrid-tls-group');
  assert.equal(r.status, 'observed');
  assert.equal(r.evidence[0].line, 1);
});

test('a commented token is not observed', () => {
  const dir = tree({ 'openssl.cnf': '# Groups = X25519MLKEM768\nGroups = X25519\n' });
  const r = byId(observe(dir), 'hybrid-tls-group');
  assert.equal(r.status, 'not-observed');
  assert.equal(r.evidence.length, 0);
});

test('an excluded token is recorded as excluded, not as observed', () => {
  const dir = tree({ 'openssl.cnf': 'Groups = -X25519MLKEM768:X25519\n' });
  const r = byId(observe(dir), 'hybrid-tls-group');
  assert.equal(r.status, 'not-observed');
  assert.equal(r.excluded.length, 1);
  assert.equal(r.excluded[0].token, 'X25519MLKEM768');
});

test('an SSH host-key algorithm is reported with the directive that carries it', () => {
  const dir = tree({ sshd_config: 'HostKeyAlgorithms ssh-ed25519,mlkem768x25519-sha256\n' });
  const r = byId(observe(dir), 'ssh-hybrid-key-exchange');
  assert.equal(r.status, 'observed');
  assert.equal(r.evidence[0].key, 'HostKeyAlgorithms');
});

test('an SSH user-key algorithm is reported under its own directive', () => {
  const dir = tree({ sshd_config: 'PubkeyAcceptedAlgorithms ssh-ed25519,ssh-mldsa44-ed25519\n' });
  const r = byId(observe(dir), 'ssh-hybrid-key-exchange');
  assert.equal(r.status, 'observed');
  assert.equal(r.evidence[0].key, 'PubkeyAcceptedAlgorithms');
});

test('the token on an unrelated directive is not an answer to the question', () => {
  const dir = tree({ sshd_config: 'Banner mlkem768x25519-sha256\n' });
  const r = byId(observe(dir), 'ssh-hybrid-key-exchange');
  assert.equal(r.status, 'not-observed');
  assert.equal(r.evidence.length, 0);
});

test('a bare `!` exclusion in an SSH algorithm list is not a use', () => {
  const dir = tree({ sshd_config: 'PubkeyAcceptedAlgorithms !ssh-mldsa44-ed25519,ssh-ed25519\n' });
  const r = byId(observe(dir), 'ssh-hybrid-key-exchange');
  assert.equal(r.status, 'not-observed');
  assert.equal(r.excluded.length, 1);
});

test('an empty tree answers unclear, not no', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-empty-'));
  const r = observe(dir);
  for (const o of r.observations) assert.equal(o.status, 'unclear');
  assert.equal(r.scanned.configFiles, 0);
});

test('a tree with no configuration candidates answers unclear', () => {
  const dir = tree({ 'README.md': 'X25519MLKEM768 appears in prose here, not in config\n' });
  const r = observe(dir);
  assert.equal(r.scanned.configFiles, 0);
  assert.equal(byId(r, 'hybrid-tls-group').status, 'unclear');
});

test('an oversized candidate is skipped and reported, not silently dropped', () => {
  const dir = tree({ 'big.cnf': 'x'.repeat(1024 * 1024 + 1) });
  const r = observe(dir);
  assert.equal(byId(r, 'hybrid-tls-group').status, 'unclear');
  assert.equal(r.scanned.skipped.length, 1);
  assert.match(r.scanned.skipped[0].reason, /larger than/);
});

test('node_modules is not read', () => {
  const dir = tree({ 'node_modules/pkg/openssl.cnf': 'Groups = X25519MLKEM768\n' });
  const r = observe(dir);
  assert.equal(r.scanned.configFiles, 0);
});

test('candidate selection keeps sshd_config and code, drops markdown', () => {
  assert.equal(isConfigCandidate('/etc/ssh/sshd_config'), true);
  assert.equal(isConfigCandidate('/repo/app.js'), true);
  assert.equal(isConfigCandidate('/repo/README.md'), false);
  assert.equal(isConfigCandidate('/repo/Dockerfile'), false);
});

test('a missing file is reported as skipped instead of throwing', () => {
  const skipped = [];
  const out = readCandidate(path.join(os.tmpdir(), 'obs-does-not-exist-xyz.cnf'), skipped);
  assert.equal(out, null);
  assert.equal(skipped.length, 1);
  assert.equal(skipped[0].reason, 'unreadable file');
});

test('a missing directory is reported as skipped instead of throwing', () => {
  const found = [];
  const skipped = [];
  walk(path.join(os.tmpdir(), 'obs-no-such-dir-xyz'), found, skipped);
  assert.equal(found.length, 0);
  assert.equal(skipped[0].reason, 'unreadable directory');
});

test('every rule is evaluated, so a silent rule is visible as a row', () => {
  const dir = tree({ sshd_config: 'HostKeyAlgorithms mlkem768x25519-sha256\n' });
  const r = observe(dir);
  assert.equal(r.observations.length, RULES.length + 4);
  for (const rule of RULES) {
    assert.ok(r.observations.some((o) => o.id === rule.id));
  }
  assert.ok(r.observations.every((o) => typeof o.status === 'string'));
});

test('evidenceInFile reports the exact line and never invents a key', () => {
  const rule = RULES.find((x) => x.id === 'hybrid-tls-group');
  const { evidence } = evidenceInFile('a.cnf', 'one\nGroups = X25519MLKEM768\n', rule);
  assert.equal(evidence[0].line, 2);
  assert.equal(evidence[0].key, null);
  assert.equal(evidence[0].text, 'Groups = X25519MLKEM768');
});

test('render prints the status, the location, and all three notes', () => {
  const dir = tree({ 'openssl.cnf': 'Groups = X25519MLKEM768\n' });
  const text = render(observe(dir));
  assert.match(text, /\[observed\] hybrid-tls-group/);
  assert.match(text, /openssl\.cnf:1/);
  assert.match(text, /not-observed means the token was not in the files read/);
  assert.match(text, /Runtime state/);
  assert.match(text, /no statement about the security/);
});

test('a marker at the start of a line excludes the token', () => {
  const rule = RULES.find((x) => x.id === 'hybrid-tls-group');
  const { evidence, excluded } = evidenceInFile('a.cnf', '-X25519MLKEM768:X25519\n', rule);
  assert.equal(evidence.length, 0);
  assert.equal(excluded.length, 1);
});

test('one occurrence in force outvotes an exclusion on the same line', () => {
  const rule = RULES.find((x) => x.id === 'hybrid-tls-group');
  const { evidence, excluded } = evidenceInFile('a.cnf', 'Groups = X25519MLKEM768:-X25519MLKEM768\n', rule);
  assert.equal(evidence.length, 1);
  assert.equal(excluded.length, 0);
});

test('a hyphen inside a word is not an exclusion marker', () => {
  const rule = RULES.find((x) => x.id === 'hybrid-tls-group');
  const { evidence } = evidenceInFile('a.cnf', 'Groups = foo-X25519MLKEM768\n', rule);
  assert.equal(evidence.length, 1);
});

test('render prints an exclusion as an exclusion', () => {
  const dir = tree({ 'openssl.cnf': 'Groups = -X25519MLKEM768:X25519\n' });
  const text = render(observe(dir));
  assert.match(text, /\[not-observed\] hybrid-tls-group/);
  assert.match(text, /excluded .*openssl\.cnf:1 X25519MLKEM768/);
});

test('CLI --json prints parseable output and exits 0', () => {
  const dir = tree({ sshd_config: 'HostKeyAlgorithms mlkem768x25519-sha256\n' });
  const out = spawnSync(process.execPath, [CLI, dir, '--json'], { encoding: 'utf8' });
  assert.equal(out.status, 0);
  const j = JSON.parse(out.stdout);
  assert.equal(j.scanned.configFiles, 1);
});

test('CLI without a target exits 2 with usage on stderr', () => {
  const out = spawnSync(process.execPath, [CLI], { encoding: 'utf8' });
  assert.equal(out.status, 2);
  assert.match(out.stderr, /usage:/);
});

test('CLI on a missing directory exits 2', () => {
  const out = spawnSync(process.execPath, [CLI, path.join(os.tmpdir(), 'obs-nope-xyz')], { encoding: 'utf8' });
  assert.equal(out.status, 2);
  assert.match(out.stderr, /cannot read/);
});

test('CLI on a file instead of a directory exits 2', () => {
  const dir = tree({ 'openssl.cnf': 'Groups = X25519\n' });
  const out = spawnSync(process.execPath, [CLI, path.join(dir, 'openssl.cnf')], { encoding: 'utf8' });
  assert.equal(out.status, 2);
  assert.match(out.stderr, /not a directory/);
});
