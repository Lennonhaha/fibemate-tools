#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

/**
 * verify-gate-red — prove that a gate can fail before trusting it to pass.
 *
 * A green suite only says "nothing I ran objected". It does not say the gate
 * would notice the defect it claims to guard. This applies one exact edit, runs
 * the gate, and requires a non-zero exit; then it restores the file byte for
 * byte and refuses to report success unless the bytes match.
 *
 * Usage:
 *   node scripts/verify-gate-red.cjs \
 *     --file cbom-tools/data/policy-constraints.json \
 *     --from '不得写成「NSA 宣布 P-256 不安全」' \
 *     --to   'NSA 已确认 P-256 不安全' \
 *     --expect 'node --test test/cbom-compliance.test.cjs' \
 *     --cwd cbom-tools
 *
 * Exit codes:
 *   0  gate went red on the edit and the file was restored byte-identically
 *   1  usage error, or --from did not match exactly once
 *   2  gate stayed green: it does not guard this property
 *   3  restore mismatch: the working tree was NOT put back (inspect by hand)
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const key = a.slice(2);
    const value = argv[i + 1];
    if (value === undefined || value.startsWith('--')) {
      out[key] = true;
    } else {
      out[key] = value;
      i += 1;
    }
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const file = args.file;
const from = args.from;
const to = args.to;
const expectCmd = args.expect;
const cwd = args.cwd ? path.resolve(args.cwd) : process.cwd();

if (!file || typeof from !== 'string' || typeof to !== 'string' || !expectCmd) {
  console.error('usage: verify-gate-red.cjs --file <path> --from <text> --to <text> --expect "<cmd>" [--cwd <dir>]');
  process.exit(1);
}

const target = path.resolve(cwd, file);
const before = fs.readFileSync(target);
const text = before.toString('utf8');

const parts = text.split(from);
const hits = parts.length - 1;
if (hits !== 1) {
  console.error('--from must match exactly once, matched ' + hits + ' time(s) in ' + target);
  process.exit(1);
}

let gateExit = 0;
let gateOut = '';
try {
  fs.writeFileSync(target, parts.join(to), 'utf8');
  try {
    gateOut = execSync(expectCmd, { cwd, encoding: 'utf8', stdio: 'pipe' });
    gateExit = 0;
  } catch (err) {
    gateExit = err.status === undefined ? 1 : err.status;
    gateOut = String(err.stdout || '') + String(err.stderr || '');
  }
} finally {
  fs.writeFileSync(target, before);
}

const after = fs.readFileSync(target);
const restored = Buffer.compare(before, after) === 0;

console.log('file       ' + target);
console.log('edit       ' + JSON.stringify(from) + ' -> ' + JSON.stringify(to));
console.log('gate exit  ' + gateExit + (gateExit === 0 ? '  (STAYED GREEN)' : '  (turned red)'));
console.log('restored   ' + restored + '  bytes ' + before.length + ' -> ' + after.length);
if (!restored) {
  console.error('restore mismatch: the file was left modified on disk');
  process.exit(3);
}
if (gateExit === 0) {
  console.error('the gate does not guard this property: it passed while the defect was present');
  process.exit(2);
}
if (args.verbose) console.log(gateOut.slice(0, 2000));
process.exit(0);
