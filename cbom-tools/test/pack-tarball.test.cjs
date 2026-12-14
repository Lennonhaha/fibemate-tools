// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

/**
 * Smoke test for the published tarball, not the working tree.
 *
 * Two failures this is meant to catch, both of which shipped green before:
 *   1. a file the code reads at runtime (`data/*.json`) missing from
 *      package.json `files`, so the installed package throws ENOENT;
 *   2. a path that only resolves when cwd happens to be the repo.
 *
 * It packs, installs the tarball into an empty directory, and then asks the
 * installed CLI the three questions the module exists to answer — observed,
 * not-observed, unclear. Running the same three against the source tree would
 * prove nothing about what users get.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');

// npm may not ship next to the node binary that runs the tests (the bundled
// runtime here has no npm), so resolve npm-cli.js from every plausible place
// and fall back to a shell only when the JS entry can't be found.
function findNpmCli() {
  const cands = [];
  if (process.env.npm_execpath && /npm-cli\.js$/.test(process.env.npm_execpath)) cands.push(process.env.npm_execpath);
  cands.push(path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'));
  try {
    const where = execFileSync(process.platform === 'win32' ? 'where' : 'which', ['npm'], { encoding: 'utf8' });
    for (const line of where.trim().split(/\r?\n/)) {
      const p = line.trim();
      if (!p) continue;
      const dir = path.dirname(p);
      cands.push(path.join(dir, 'node_modules', 'npm', 'bin', 'npm-cli.js'));
      cands.push(path.join(dir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'));
    }
  } catch (_) { /* npm not on PATH: fall through to shell */ }
  return cands.find((p) => fs.existsSync(p)) || null;
}

const NPM_CLI = findNpmCli();

function run(cmd, args, opts) {
  // No shell: a shell would re-split `process.execPath` on the space in
  // "C:\Program Files\nodejs\node.exe".
  return execFileSync(cmd, args, { encoding: 'utf8', ...opts });
}

function npm(args, opts) {
  if (NPM_CLI) return run(process.execPath, [NPM_CLI].concat(args), opts);
  return run('npm', args, { ...opts, shell: true });
}

test('the packed tarball can answer all three states and still read data/', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-pack-'));
  const packDir = path.join(tmp, 'pack');
  fs.mkdirSync(packDir);

  const packed = npm(['pack', '--pack-destination', packDir], { cwd: ROOT });
  const tgz = packed.trim().split('\n').filter(Boolean).pop().trim();
  const tgzPath = path.join(packDir, tgz);
  assert.ok(fs.existsSync(tgzPath), 'npm pack produced ' + tgzPath);

  const app = path.join(tmp, 'app');
  fs.mkdirSync(app);
  fs.writeFileSync(path.join(app, 'package.json'), JSON.stringify({ name: 'smoke', private: true }));
  npm(['install', '--no-audit', '--no-fund', '--ignore-scripts', tgzPath], { cwd: app });

  const installed = path.join(app, 'node_modules', 'cbom-tools');
  assert.ok(fs.existsSync(path.join(installed, 'data', 'policy-constraints.json')),
    'data/policy-constraints.json must be inside the tarball');
  assert.ok(fs.existsSync(path.join(installed, 'data', 'ngcc-attack-index.json')),
    'data/ngcc-attack-index.json must be inside the tarball');

  const cli = path.join(installed, 'observations.cjs');
  const ask = (dir) => JSON.parse(run(process.execPath, [cli, dir, '--json'], { cwd: tmp }));

  // 1. observed — the token is present in a config file that was read.
  const observedDir = path.join(tmp, 'case-observed');
  fs.mkdirSync(observedDir);
  fs.writeFileSync(path.join(observedDir, 'sshd_config'),
    'HostKeyAlgorithms ssh-ed25519,mlkem768x25519-sha256\n');
  const observed = ask(observedDir);
  const ssh = observed.observations.find((o) => o.id === 'ssh-hybrid-key-exchange');
  assert.ok(ssh, 'ssh rule present');
  assert.equal(ssh.status, 'observed');
  assert.ok(ssh.evidence.some((e) => e.token === 'mlkem768x25519-sha256'));

  // 2. not-observed — the file was read, the token was not in it.
  const absentDir = path.join(tmp, 'case-absent');
  fs.mkdirSync(absentDir);
  fs.writeFileSync(path.join(absentDir, 'sshd_config'), 'HostKeyAlgorithms ssh-ed25519\n');
  const absent = ask(absentDir);
  const sshAbsent = absent.observations.find((o) => o.id === 'ssh-hybrid-key-exchange');
  assert.equal(sshAbsent.status, 'not-observed');
  assert.ok(sshAbsent.hint.includes('does not mean'));

  // 3. unclear — no config file in scope, so the question was never asked.
  const emptyDir = path.join(tmp, 'case-empty');
  fs.mkdirSync(emptyDir);
  const empty = ask(emptyDir);
  assert.ok(empty.observations.length > 0);
  for (const row of empty.observations) {
    assert.equal(row.status, 'unclear', row.id + ' should be unclear with no config in scope');
  }

  // 4. the shipped data file is the one the command actually reads.
  const curveDir = path.join(tmp, 'case-curve');
  fs.mkdirSync(curveDir);
  fs.writeFileSync(path.join(curveDir, 'openssl.cnf'), 'group = secp256r1\n');
  const curve = ask(curveDir);
  const p256 = curve.observations.find((o) => o.id === 'curve-p256');
  const ids = p256.constraints.map((c) => c.id).sort();
  assert.deepEqual(ids, ['chrome-p256-ca-2027', 'cnsa2-acquisition-2027', 'nist-ir8547-2030']);
});
