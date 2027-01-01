#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// Fixed recall bench for cbom-scan.
//
// The sample set is checked in under cbom-tools/fixtures/recall-bench/ so the
// measurement is the same on every run. A positive case fails when an expected
// component is missing; the negative case fails when any component is reported
// (it must scan as 0 components and exit 0). Known gaps stay documented in the
// README rather than being silently counted as passes here.
//
// Usage:
//   node scripts/recall-bench.cjs [--fixtures <dir>]

'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const REPO_ROOT = path.resolve(__dirname, '..');
const SCAN = path.join(REPO_ROOT, 'cbom-tools', 'cbom-scan.cjs');
const DEFAULT_FIXTURES = path.join(REPO_ROOT, 'cbom-tools', 'fixtures', 'recall-bench');

const CASES = [
  {
    id: 'hkdf-local',
    dir: 'hkdf-local',
    expect: ['HKDF'],
    description: 'hand-written HKDF helper (hkdfExtract / hkdfExpand)',
  },
  {
    id: 'xsalsa20-poly1305-open',
    dir: 'xsalsa20-poly1305-open',
    expect: ['XSalsa20'],
    description: 'compound xsalsa20_poly1305_open identifier (#315)',
  },
  {
    id: 'java-jce',
    dir: 'java-jce',
    expect: ['AES-GCM', 'MD5'],
    description: 'Java JCE Cipher.getInstance and MessageDigest.getInstance',
  },
  {
    id: 'go-block-mode',
    dir: 'go-block-mode',
    expect: ['AES-CBC'],
    description: 'Go aes.NewCipher paired with cipher.NewCBCEncrypter',
  },
  {
    id: 'variable-selected',
    dir: 'variable-selected',
    expect: ['AES-GCM'],
    description: 'algorithm literal selected through a variable',
  },
  {
    id: 'no-algorithm',
    dir: 'no-algorithm',
    expect: [],
    negative: true,
    description: 'negative control: no algorithm, must report 0 components',
  },
];

function usage() {
  console.log('usage: node scripts/recall-bench.cjs [--fixtures <dir>]');
}

function parseArgs(argv) {
  let fixtures = DEFAULT_FIXTURES;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--fixtures') {
      const value = argv[++i];
      if (!value || value.startsWith('--')) return { error: '--fixtures needs a directory' };
      fixtures = path.resolve(value);
    } else if (arg.startsWith('--fixtures=')) {
      const value = arg.slice('--fixtures='.length);
      if (!value) return { error: '--fixtures needs a directory' };
      fixtures = path.resolve(value);
    } else if (arg === '--help' || arg === '-h') {
      return { help: true };
    } else {
      return { error: 'unknown argument: ' + arg };
    }
  }
  return { fixtures };
}

function scanSample(dir) {
  const r = spawnSync(process.execPath, [SCAN, '--dir', dir], {
    encoding: 'utf8',
    maxBuffer: 16 << 20,
  });
  if (r.error) return { error: 'failed to start scanner: ' + r.error.message };
  if (r.status !== 0) {
    return { error: `scanner exited ${r.status}: ${(r.stderr || '').trim().slice(0, 300)}` };
  }
  if (!r.stdout || r.stdout.charCodeAt(0) === 0xFEFF) {
    return { error: 'scanner output is empty or starts with a BOM' };
  }
  let bom;
  try {
    bom = JSON.parse(r.stdout);
  } catch (err) {
    return { error: 'scanner output is not valid JSON: ' + err.message };
  }
  if (!bom || typeof bom !== 'object' || !Array.isArray(bom.components)) {
    return { error: 'scanner output has no components array' };
  }
  const names = [];
  for (const comp of bom.components) {
    if (!comp || typeof comp.name !== 'string' || !comp.name) {
      return { error: 'scanner output contains a component without a name' };
    }
    names.push(comp.name);
  }
  return { names };
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    usage();
    process.exit(0);
  }
  if (args.error) {
    console.error('recall-bench: ' + args.error);
    usage();
    process.exit(2);
  }
  const fixtures = args.fixtures;
  let stat;
  try {
    stat = fs.statSync(fixtures);
  } catch (err) {
    console.error(`recall-bench: --fixtures not found: ${fixtures} (${err.code || err.message})`);
    process.exit(2);
  }
  if (!stat.isDirectory()) {
    console.error('recall-bench: --fixtures is not a directory: ' + fixtures);
    process.exit(2);
  }

  console.log('recall-bench: fixtures ' + fixtures);
  let positiveTotal = 0;
  let positivePassed = 0;
  let negativeTotal = 0;
  let negativePassed = 0;
  let failed = 0;

  for (const c of CASES) {
    if (c.negative) negativeTotal++;
    else positiveTotal++;

    const dir = path.join(fixtures, c.dir);
    let dirStat = null;
    try { dirStat = fs.statSync(dir); } catch { /* missing */ }
    if (!dirStat || !dirStat.isDirectory()) {
      console.error(`FAIL ${c.id}: sample directory missing: ${dir}`);
      failed++;
      continue;
    }

    const result = scanSample(dir);
    if (result.error) {
      console.error(`FAIL ${c.id}: ${result.error}`);
      failed++;
      continue;
    }

    if (c.negative) {
      if (result.names.length === 0) {
        negativePassed++;
        console.log(`PASS ${c.id}: 0 components (expected 0)`);
      } else {
        console.error(`FAIL ${c.id}: expected 0 components, got ${result.names.join(', ')}`);
        failed++;
      }
    } else {
      const got = new Set(result.names);
      const missing = c.expect.filter((name) => !got.has(name));
      if (missing.length === 0) {
        positivePassed++;
        const extras = result.names.filter((name) => !c.expect.includes(name));
        console.log(
          `PASS ${c.id}: ${c.expect.join(', ')}` +
          (extras.length ? ` (also reported: ${extras.sort().join(', ')})` : '')
        );
      } else {
        console.error(
          `FAIL ${c.id}: missing ${missing.join(', ')} ` +
          `(got: ${result.names.length ? result.names.join(', ') : 'none'})`
        );
        failed++;
      }
    }
  }

  console.log(
    `recall-bench: positive ${positivePassed}/${positiveTotal}, ` +
    `negative ${negativePassed}/${negativeTotal}`
  );
  if (failed > 0 || positivePassed !== positiveTotal || negativePassed !== negativeTotal) {
    console.error(`recall-bench: FAIL (${failed} sample(s) failed)`);
    process.exit(1);
  }
  console.log('recall-bench: PASS');
  process.exit(0);
}

if (require.main === module) main();

module.exports = { CASES, DEFAULT_FIXTURES, SCAN, parseArgs, scanSample };
