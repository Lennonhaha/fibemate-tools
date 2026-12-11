// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

// Configuration observations for hybrid post-quantum key exchange.
//
// What this module is: a reader that reports whether a *local configuration
// file* names a hybrid PQC algorithm, and if so where. What it is not: a
// verdict. "Not observed" means the string is not in the files this module
// reads. It does not mean the feature is off — a runtime may differ from its
// on-disk configuration, defaults may enable a group that no file mentions,
// and `sshd -T` output is not on disk at all. Every one of those gaps is
// printed with the result rather than left for the reader to assume.
//
// The same distinction the rest of the toolchain uses applies here: absence of
// evidence is not evidence of absence, so it never becomes a red finding.

const fs = require('node:fs');
const path = require('node:path');

const MAX_BYTES = 1024 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.cache', 'vendor']);
const CONFIG_EXT = new Set(['.conf', '.cnf', '.cfg', '.ini', '.yaml', '.yml', '.toml', '.json']);
const CODE_EXT = new Set(['.go', '.cjs', '.mjs', '.js', '.py', '.rs']);
// Files without an extension are configuration by convention (sshd_config,
// ssh_config). They are read only when the name matches, because scanning every
// extensionless file in a tree would report binaries and fixtures.
const EXTENSIONLESS_CONFIG = new Set(['sshd_config', 'ssh_config', 'openssl.cnf', 'ssh_config.d']);

// Tokens are matched case-sensitively: `X25519MLKEM768` is the registered group
// name, and a case-insensitive match would also hit prose spelling it loosely.
const RULES = [
  {
    id: 'hybrid-tls-group',
    question: 'Is a hybrid PQC key-exchange group named in local TLS/Go configuration?',
    tokens: ['X25519MLKEM768'],
    keys: null,
  },
  {
    id: 'ssh-hybrid-key-exchange',
    question: 'Is a hybrid PQC key-exchange or host-key algorithm named in local SSH configuration?',
    tokens: ['mlkem768x25519-sha256', 'ssh-mldsa44-ed25519'],
    keys: ['HostKeyAlgorithms', 'PubkeyAcceptedAlgorithms', 'PubkeyAcceptedKeyTypes', 'KexAlgorithms'],
  },
];

const SSHD_NAME = /^[A-Za-z][A-Za-z0-9]*$/;
const COMMENT = /^\s*(?:#|;|\/\/)/;

function isConfigCandidate(file) {
  const base = path.basename(file);
  const ext = path.extname(file).toLowerCase();
  if (!ext) return EXTENSIONLESS_CONFIG.has(base);
  if (CONFIG_EXT.has(ext)) return true;
  return CODE_EXT.has(ext);
}

function walk(root, found, skipped) {
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    skipped.push({ file: root, reason: 'unreadable directory' });
    return;
  }
  for (const entry of entries) {
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(full, found, skipped);
      continue;
    }
    if (!entry.isFile()) continue;
    if (isConfigCandidate(full)) found.push(full);
  }
}

function readCandidate(file, skipped) {
  try {
    const content = fs.readFileSync(file, 'utf8');
    if (Buffer.byteLength(content, 'utf8') > MAX_BYTES) {
      skipped.push({ file, reason: 'larger than ' + MAX_BYTES + ' bytes' });
      return null;
    }
    return content;
  } catch {
    skipped.push({ file, reason: 'unreadable file' });
    return null;
  }
}

// A token is excluded when the character immediately before it is `-` or `!`
// and that marker starts the list item: at the start of the line, after
// whitespace, or after a `,`/`:` separator. Written with indexOf and a
// single-character test on purpose: a regex of the form `(?:^|[\s,:])[-!]token`
// is an alternation whose first branch can match the empty string, which
// CodeQL reads as a backtracking risk on attacker-supplied configuration text.
function isNegatedAt(line, at) {
  if (at === 0) return false;
  const marker = line[at - 1];
  if (marker !== '-' && marker !== '!') return false;
  if (at - 1 === 0) return true;
  const before = line[at - 2];
  return before === ' ' || before === '\t' || before === ',' || before === ':';
}

function classifyToken(line, token) {
  let from = 0;
  let sawExcluded = false;
  for (;;) {
    const at = line.indexOf(token, from);
    // No occurrence left. An excluded occurrence is reported as excluded rather
    // than dropped, so the caller can see the token was there and neutralized.
    if (at < 0) return sawExcluded ? 'excluded' : 'absent';
    if (isNegatedAt(line, at)) {
      sawExcluded = true;
      from = at + token.length;
      continue;
    }
    // One occurrence in force is enough: the same line may both exclude and
    // list a token (`Groups = X25519MLKEM768:-X25519MLKEM768`), and the list
    // entry is the one that decides.
    return 'use';
  }
}

function isSpace(ch) {
  return ch === ' ' || ch === '\t';
}

// Reads the directive name off a configuration line without a regex.
// `^\s*(\w+)\s+(.*)$` is a trailing-anchor pattern on caller-supplied text —
// the shape that backtracks badly on a long line of spaces — so the name is
// taken by walking to the first space and validating it with an anchored,
// single-quantifier test.
function keyOf(line, rule) {
  if (!rule.keys) return null;
  const trimmed = line.trim();
  let i = 0;
  while (i < trimmed.length && !isSpace(trimmed[i])) i++;
  if (i === 0) return null;
  const name = trimmed.slice(0, i);
  if (!SSHD_NAME.test(name)) return null;
  const hit = rule.keys.find((k) => k.toLowerCase() === name.toLowerCase());
  return hit || null;
}

// Returns the evidence for one rule across one file. A line is skipped when it
// is a comment or when the token appears only behind a `-`/`!` exclusion.
function evidenceInFile(file, content, rule) {
  const evidence = [];
  const excluded = [];
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (COMMENT.test(line)) continue;
    for (const token of rule.tokens) {
      if (!line.includes(token)) continue;
      const key = keyOf(line, rule);
      // A rule that expects a key wants the token inside that key's value.
      // A token on a line that starts some other directive is not an answer to
      // this question, and reporting it would be a false positive.
      if (rule.keys && !key) continue;
      const verdict = classifyToken(line, token);
      if (verdict === 'excluded') {
        excluded.push({ file, line: i + 1, token });
        continue;
      }
      if (verdict === 'absent') continue;
      evidence.push({ file, line: i + 1, key, token, text: line.trim() });
    }
  }
  return { evidence, excluded };
}

function observe(root) {
  const files = [];
  const skipped = [];
  walk(root, files, skipped);
  // `scanned` holds {file, perRule}; a file that cannot be read is reported as
  // skipped instead, so the count of files actually read is never inflated.
  const scanned = [];
  for (const file of files) {
    const content = readCandidate(file, skipped);
    if (content === null) continue;
    const perRule = {};
    for (const rule of RULES) {
      perRule[rule.id] = evidenceInFile(file, content, rule);
    }
    scanned.push({ file, perRule });
  }
  const observations = RULES.map((rule) => {
    const evidence = [];
    const excluded = [];
    for (const entry of scanned) {
      const r = entry.perRule[rule.id];
      evidence.push(...r.evidence);
      excluded.push(...r.excluded);
    }
    // Three states, and the third one is the important one. `unclear` is not a
    // soft no: with no configuration file in scope, the question was never
    // asked, so answering "no" would be a claim this reader cannot support.
    let status = 'not-observed';
    if (evidence.length > 0) status = 'observed';
    else if (scanned.length === 0) status = 'unclear';
    return {
      id: rule.id,
      question: rule.question,
      status,
      evidence,
      excluded,
    };
  });
  return {
    scanned: { configFiles: scanned.length, skipped },
    observations,
    notes: [
      'Reads local configuration and source files only. Runtime state (for example `sshd -T`, an OpenSSL provider loaded at run time, or a platform default that no file mentions) is out of scope.',
      'not-observed means the token was not in the files read. It does not mean the algorithm is disabled.',
      'Names are reported as found. This reader makes no statement about the security of any named algorithm.',
    ],
  };
}

function render(result) {
  const out = [];
  out.push('Scanned: ' + result.scanned.configFiles + ' configuration file(s)');
  for (const o of result.observations) {
    out.push('');
    out.push('[' + o.status + '] ' + o.id);
    out.push('  ' + o.question);
    for (const e of o.evidence) {
      out.push('  ' + e.file + ':' + e.line + (e.key ? ' (' + e.key + ')' : '') + ' ' + e.token);
    }
    for (const e of o.excluded) {
      out.push('  excluded ' + e.file + ':' + e.line + ' ' + e.token);
    }
  }
  out.push('');
  for (const n of result.notes) out.push('note: ' + n);
  return out.join('\n');
}

function main(argv) {
  const args = argv.slice(2);
  const asJson = args.includes('--json');
  const target = args.find((a) => !a.startsWith('--'));
  if (!target) {
    process.stderr.write('usage: cbom-observations <dir> [--json]\n');
    return 2;
  }
  let stat;
  try {
    stat = fs.statSync(target);
  } catch {
    process.stderr.write('error: cannot read ' + target + '\n');
    return 2;
  }
  if (!stat.isDirectory()) {
    process.stderr.write('error: not a directory: ' + target + '\n');
    return 2;
  }
  const result = observe(target);
  process.stdout.write((asJson ? JSON.stringify(result, null, 2) : render(result)) + '\n');
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv);
}

module.exports = { RULES, observe, render, isConfigCandidate, evidenceInFile, readCandidate, walk, classifyToken, isNegatedAt };
