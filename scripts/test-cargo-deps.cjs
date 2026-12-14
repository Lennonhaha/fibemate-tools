#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// test-cargo-deps.cjs — self-contained checks for the WP1/WP2 inventory.
// Run: node test-cargo-deps.cjs

'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const {
  parseToml,
  parseCargoManifest,
  parseCargoLock,
  collectCargoProject,
} = require('./cargo-manifest.cjs');

let checks = 0;
function check(name, fn) {
  fn();
  checks += 1;
  console.log(`PASS ${name}`);
}

check('TOML subset: multiline string, trailing comma, table', () => {
  const doc = parseToml('title = """\nhello\nworld"""\narr = [1, 2,]\n[t]\nenabled = true\n');
  assert.equal(doc.title, 'hello\nworld');
  assert.deepEqual(doc.arr, [1, 2]);
  assert.equal(doc.t.enabled, true);
});

check('Cargo.toml: three dependency scopes and target table', () => {
  const manifest = parseCargoManifest(
    '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
    + '[dependencies]\nserde = { version = "1", features = ["derive"], optional = true }\nsha2 = "0.10"\n\n'
    + '[dev-dependencies]\ntempfile = "3"\n\n'
    + '[build-dependencies]\ncc = "1"\n\n'
    + "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
    { manifestPath: 'Cargo.toml' },
  );
  const byName = new Map(manifest.dependencies.map((d) => [d.name, d]));
  assert.equal(byName.get('serde').scope, 'normal');
  assert.deepEqual(byName.get('serde').features, ['derive']);
  assert.equal(byName.get('serde').optional, true);
  assert.equal(byName.get('tempfile').scope, 'dev');
  assert.equal(byName.get('cc').scope, 'build');
  assert.equal(byName.get('libc').target, 'cfg(unix)');
});

check('Cargo.lock: [[package]] keeps name/version only', () => {
  const lock = parseCargoLock(
    'version = 3\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["sha2"]\n\n'
    + '[[package]]\nname = "sha2"\nversion = "0.10.8"\n',
  );
  assert.deepEqual(lock.packages, [
    { name: 'demo', version: '0.1.0' },
    { name: 'sha2', version: '0.10.8' },
  ]);
  for (const pkg of lock.packages) {
    assert.deepEqual(Object.keys(pkg).sort(), ['name', 'version']);
  }
});

check('Cargo.lock: malformed package entries are warned about', () => {
  const lock = parseCargoLock(
    'version = 3\n\n[[package]]\nname = "ok"\nversion = "1.0.0"\n\n'
    + '[[package]]\nname = "missing-version"\n',
  );
  assert.deepEqual(lock.packages, [{ name: 'ok', version: '1.0.0' }]);
  assert.equal(lock.warnings.length, 1);
  assert.match(lock.warnings[0], /missing version/);
});

check('project: workspace inheritance and target/ exclusion', () => {
  const root = path.join(__dirname, 'fixtures', 'cargo-project');
  const result = collectCargoProject(root);

  assert.equal(result.manifests.length, 2);
  assert.deepEqual(
    result.manifests.map((m) => m.path).sort(),
    ['Cargo.toml', 'member/Cargo.toml'],
  );
  assert.ok(result.manifests.every((m) => !m.path.startsWith('target/')));
  assert.ok(!result.dependencies.some((d) => d.name === 'target-only'));

  const rootManifest = result.manifests.find((m) => m.path === 'Cargo.toml');
  assert.equal(rootManifest.workspace, true);
  const byName = new Map(rootManifest.dependencies.map((d) => [d.name, d]));

  assert.equal(byName.get('serde').version, '1.0');
  assert.deepEqual(byName.get('serde').features, ['derive']);
  assert.equal(byName.get('serde').optional, true);
  assert.equal(byName.get('sha2').version, '0.10');
  assert.equal(byName.get('my-alias').package, 'sha1');
  assert.equal(byName.get('workspace-dep').version, '2');
  assert.equal(byName.get('workspace-dep').workspaceInherited, true);
  assert.equal(byName.get('workspace-dep').workspaceSource, 'Cargo.toml');
  assert.equal(byName.get('tempfile').scope, 'dev');
  assert.equal(byName.get('cc').scope, 'build');
  assert.equal(byName.get('libc').target, 'cfg(unix)');
  assert.equal(byName.get('winapi').scope, 'dev');
  assert.equal(byName.get('winapi').target, 'cfg(windows)');
  assert.equal(byName.get('winres').scope, 'build');
  assert.equal(byName.get('winres').target, 'cfg(windows)');

  const member = result.manifests.find((m) => m.path === 'member/Cargo.toml');
  assert.equal(member.dependencies[0].name, 'demo');
  assert.equal(member.dependencies[0].path, '..');

  assert.equal(result.lockfiles.length, 1);
  assert.deepEqual(result.lockfiles[0].packages, [
    { name: 'demo', version: '0.1.0' },
    { name: 'sha2', version: '0.10.8' },
  ]);
  assert.equal(result.warnings.length, 0);
});

console.log(`\n${checks}/${checks} checks passed`);
