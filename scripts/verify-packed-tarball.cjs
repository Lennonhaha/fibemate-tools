#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

// Pack a package, extract the tarball, run `npm test` inside the extracted
// package, and assert the expected contract:
//   pass        -> exit 0 and a real test summary (never `tests 0`)
//   clear-fail  -> non-zero with the guard message, never `tests 0` and never
//                  a raw MODULE_NOT_FOUND crash

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const NPM = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const IS_WIN = process.platform === 'win32';

function usage(msg) {
  if (msg) console.error(msg);
  console.error('usage: node scripts/verify-packed-tarball.cjs --dir <package-dir> --expect pass|clear-fail');
  process.exit(2);
}

const args = process.argv.slice(2);
let dirArg = '';
let expect = '';
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--dir') dirArg = args[++i] || '';
  else if (args[i] === '--expect') expect = args[++i] || '';
  else usage('unknown argument: ' + args[i]);
}
if (!dirArg) usage('missing --dir');

const dir = path.resolve(dirArg);
const manifestPath = path.join(dir, 'package.json');
if (!fs.existsSync(manifestPath)) usage('no package.json at ' + manifestPath);
const pkg = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
if (!expect) expect = pkg.name === 'verifact' ? 'pass' : 'clear-fail';
if (expect !== 'pass' && expect !== 'clear-fail') usage('--expect must be pass or clear-fail');
const label = `${pkg.name}@${pkg.version}`;

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'packed-tarball-'));
function cleanup() {
  if (tmp.startsWith(os.tmpdir()) && path.basename(tmp).startsWith('packed-tarball-')) {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
function finish(ok, detail, output) {
  if (output) {
    const tail = String(output).trimEnd().split(/\r?\n/).slice(-12).join('\n');
    if (tail) console.log('--- last output lines ---\n' + tail);
  }
  cleanup();
  if (ok) {
    console.log(`PACKED TARBALL OK: ${label} ${expect} (${detail})`);
    process.exit(0);
  }
  console.error(`PACKED TARBALL FAILED: ${label} ${expect}: ${detail}`);
  process.exit(1);
}

try {
  const packed = spawnSync(NPM, ['pack', '--silent', '--pack-destination', tmp], {
    cwd: dir,
    encoding: 'utf8',
    shell: IS_WIN,
    timeout: 180000,
  });
  if (packed.status !== 0) {
    finish(false, 'npm pack failed', `${packed.stdout || ''}${packed.stderr || ''}`);
  }
  const lines = String(packed.stdout || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const tgz = lines[lines.length - 1];
  if (!tgz || !tgz.endsWith('.tgz')) {
    finish(false, 'could not find packed tarball name', `${packed.stdout || ''}${packed.stderr || ''}`);
  }

  const extracted = spawnSync('tar', ['-xzf', tgz], {
    cwd: tmp,
    encoding: 'utf8',
    timeout: 180000,
  });
  if (extracted.status !== 0) {
    finish(false, 'tar extraction failed', `${extracted.stdout || ''}${extracted.stderr || ''}`);
  }
  const unpacked = path.join(tmp, 'package');
  if (!fs.existsSync(path.join(unpacked, 'package.json'))) {
    finish(false, 'extracted tarball has no package/package.json');
  }

  const ran = spawnSync(NPM, ['test'], {
    cwd: unpacked,
    encoding: 'utf8',
    shell: IS_WIN,
    timeout: 300000,
  });
  const out = `${ran.stdout || ''}${ran.stderr || ''}`;
  const rc = ran.status === null ? 1 : ran.status;
  const falseGreen = /\btests\s+0\b/.test(out);
  const rawMissing = /(?:ERR_)?MODULE_NOT_FOUND/.test(out);
  const clearMessage = out.includes('Tests are not shipped in the npm package');

  if (expect === 'clear-fail') {
    if (rc === 0) finish(false, 'unpacked npm test exited 0 (false green)', out);
    if (falseGreen) finish(false, 'unpacked npm test printed tests 0', out);
    if (rawMissing) finish(false, 'unpacked npm test crashed with MODULE_NOT_FOUND', out);
    if (!clearMessage) finish(false, 'unpacked npm test did not print the clear guard message', out);
    finish(true, `rc=${rc}, clear guard message present, no tests 0, no MODULE_NOT_FOUND`, out);
  }

  if (rc !== 0) finish(false, `unpacked npm test exited ${rc}`, out);
  if (falseGreen) finish(false, 'unpacked npm test printed tests 0', out);
  if (rawMissing) finish(false, 'unpacked npm test crashed with MODULE_NOT_FOUND', out);
  if (!/passed/i.test(out)) finish(false, 'unpacked npm test exited 0 without a passed summary', out);
  finish(true, `rc=0, real tests passed (${(out.match(/\d+\/\d+ passed/) || ['summary present'])[0]})`, out);
} finally {
  cleanup();
}
