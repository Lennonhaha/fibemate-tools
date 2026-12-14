#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// cargo-deps.cjs — standalone Rust dependency inventory.
//
// This is intentionally not wired into the cbom-tools CLI yet. It prints a
// JSON inventory or writes one with --out; it never scans source files and
// never maps crates to algorithms.

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { collectCargoProject } = require('./cargo-manifest.cjs');

function usage() {
  console.log(`cargo-deps — Cargo.toml / Cargo.lock dependency inventory

Usage:
  node cargo-deps.cjs [project-dir] [--dir <project-dir>] [--out <file>] [--pretty]

Defaults: project-dir = ".", pretty = true.
The walk always skips target/, .git/, node_modules/ and build output dirs.
`);
}

function parseArgs(argv) {
  const args = { dir: null, out: null, pretty: true };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--dir') {
      i += 1;
      if (i >= argv.length) throw new Error('--dir needs a directory');
      args.dir = argv[i];
    } else if (arg.startsWith('--dir=')) {
      args.dir = arg.slice('--dir='.length);
    } else if (arg === '--out') {
      i += 1;
      if (i >= argv.length) throw new Error('--out needs a file');
      args.out = argv[i];
    } else if (arg.startsWith('--out=')) {
      args.out = arg.slice('--out='.length);
    } else if (arg === '--pretty') {
      args.pretty = true;
    } else if (arg === '--compact') {
      args.pretty = false;
    } else if (arg.startsWith('-')) {
      throw new Error(`unknown option: ${arg}`);
    } else if (args.dir === null) {
      args.dir = arg;
    } else {
      throw new Error(`unexpected argument: ${arg}`);
    }
  }
  if (args.dir === null) args.dir = '.';
  return args;
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`cargo-deps: ${err.message}`);
    process.exit(2);
  }
  if (args.help) {
    usage();
    return;
  }

  const root = path.resolve(args.dir);
  let result;
  try {
    result = collectCargoProject(root);
  } catch (err) {
    console.error(`cargo-deps: ${err.message}`);
    process.exit(2);
  }

  const text = JSON.stringify(result, null, args.pretty ? 2 : 0) + '\n';
  if (args.out) {
    const out = path.resolve(args.out);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, text, 'utf8');
    console.log(`cargo-deps: wrote ${out}`);
    console.log(`cargo-deps: manifests=${result.manifests.length} dependencies=${result.dependencies.length} lockfiles=${result.lockfiles.length} warnings=${result.warnings.length}`);
    return;
  }
  process.stdout.write(text);
}

main();
