// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

// Configuration observations for hybrid post-quantum key exchange, named
// algorithms with public cryptanalysis, and named elliptic curves with dated
// external constraints.
//
// What this module is: a reader that reports whether a *local file* names a
// token, and if so where. What it is not: a verdict. "Not observed" means the
// string is not in the files this module reads. It does not mean the feature is
// off — a runtime may differ from its on-disk configuration, defaults may
// enable a group that no file mentions, and `sshd -T` output is not on disk at
// all. Every one of those gaps is printed with the result rather than left for
// the reader to assume.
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
// ssh_config) or dependency manifests (go.mod). They are read only when the
// name matches, because scanning every extensionless file in a tree would
// report binaries and fixtures.
const EXTENSIONLESS_CONFIG = new Set([
  'sshd_config', 'ssh_config', 'openssl.cnf', 'ssh_config.d',
  'go.mod', 'go.sum', 'Cargo.lock', 'Pipfile', 'poetry.lock',
]);
// Dependency manifests name an algorithm once, as a package, rather than at a
// call site. Read them by name so a `.txt` manifest is not missed.
const MANIFEST_NAMES = new Set([
  'requirements.txt', 'package.json', 'Cargo.toml', 'go.mod', 'Pipfile', 'poetry.lock',
]);
const DATA_DIR = path.join(__dirname, 'data');

// Tokens are matched case-sensitively for the configuration rules:
// `X25519MLKEM768` is the registered group name, and a case-insensitive match
// would also hit prose spelling it loosely. Catalog rules opt into a
// word-boundary, case-insensitive match because package names are lowercase.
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

// Curves. P-256 is listed separately because the dated constraints below name
// it; P-384/P-521 get their own row so that "a longer curve" is not silently
// read as "post-quantum".
const CURVE_GROUPS = [
  {
    id: 'curve-p256',
    question: 'Does any local file name the P-256 curve (also spelled secp256r1 or prime256v1)?',
    tokens: ['P-256', 'secp256r1', 'prime256v1'],
    kind: 'constraint',
  },
  {
    id: 'curve-p384-p521',
    question: 'Does any local file name P-384 or P-521?',
    tokens: ['P-384', 'P-521', 'secp384r1', 'secp521r1'],
    kind: 'note',
    note: 'A longer classical curve buys margin against known classical attacks. It is not a post-quantum answer, and no published guidance says it addresses the undisclosed weaknesses reported in December 2026.',
  },
];

const SSHD_NAME = /^[A-Za-z][A-Za-z0-9]*$/;
const COMMENT = /^\s*(?:#|;|\/\/)/;

function loadJsonFile(dir, name) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
  } catch {
    return null;
  }
}

// Missing or malformed data files leave the catalog empty rather than throwing:
// the configuration observations still work, and the caller sees no catalog
// rows instead of a crash with no output.
function loadIntel(dir) {
  const attacks = loadJsonFile(dir, 'ngcc-attack-index.json') || {};
  const constraints = loadJsonFile(dir, 'policy-constraints.json') || {};
  return {
    entries: attacks.entries || [],
    constraints: constraints.constraints || [],
  };
}

function buildCatalogRules(intel) {
  const rules = intel.entries.map((e) => ({
    id: 'ngcc-' + (e.aliases && e.aliases[0] ? e.aliases[0] : e.id),
    question: 'Does any local file name ' + e.algorithm + ' (' + e.programme + ' ' + e.candidate_ref + ')?',
    tokens: e.aliases || [],
    keys: null,
    match: 'word',
    kind: 'attack',
    entry: e,
  }));
  for (const group of CURVE_GROUPS) {
    const refs = intel.constraints.filter((c) =>
      (c.trigger_tokens || []).some((t) => group.tokens.includes(t)));
    rules.push({
      id: group.id,
      question: group.question,
      tokens: group.tokens,
      keys: null,
      match: 'word',
      kind: group.kind,
      constraints: refs,
      note: group.note,
    });
  }
  return rules;
}

function isConfigCandidate(file) {
  const base = path.basename(file);
  const ext = path.extname(file).toLowerCase();
  if (MANIFEST_NAMES.has(base)) return true;
  if (base.startsWith('requirements') && ext === '.txt') return true;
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

function isWordChar(ch) {
  return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '_';
}

// Case-insensitive whole-word test, again without a dynamic regex. `origami`
// must not match `origamiish`, and `P-256` must not match `P-2560`.
function nameAt(line, token) {
  const lower = line.toLowerCase();
  const needle = token.toLowerCase();
  let from = 0;
  for (;;) {
    const at = lower.indexOf(needle, from);
    if (at < 0) return false;
    const before = at === 0 ? '' : lower[at - 1];
    const afterAt = at + needle.length;
    const after = afterAt >= lower.length ? '' : lower[afterAt];
    const okBefore = before === '' || !isWordChar(before);
    const okAfter = after === '' || !isWordChar(after);
    if (okBefore && okAfter) return true;
    from = at + needle.length;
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
      const present = rule.match === 'word' ? nameAt(line, token) : line.includes(token);
      if (!present) continue;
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

function describe(rule, status, evidence, excluded) {
  const row = { id: rule.id, question: rule.question, status, evidence, excluded };
  // `not-observed` is a statement about the files read, not about the system.
  // The hint travels with the row so a JSON consumer cannot read the status
  // alone and conclude the algorithm is unused.
  if (status === 'not-observed') {
    row.hint = 'Not found in the files read. This does not mean the algorithm is unused or disabled.';
  }
  if (rule.kind === 'attack') {
    row.algorithm = rule.entry.algorithm;
    row.attack = rule.entry.attack;
    row.cost_claim = rule.entry.cost_claim;
    row.source = rule.entry.source;
    row.boundary = rule.entry.boundary;
    row.reproduced_here = rule.entry.reproduced_here === true;
  }
  if (rule.constraints) row.constraints = rule.constraints;
  if (rule.note) row.note = rule.note;
  return row;
}

function observe(root) {
  const files = [];
  const skipped = [];
  walk(root, files, skipped);
  const rules = RULES.concat(buildCatalogRules(loadIntel(DATA_DIR)));
  // `scanned` holds {file, perRule}; a file that cannot be read is reported as
  // skipped instead, so the count of files actually read is never inflated.
  const scanned = [];
  for (const file of files) {
    const content = readCandidate(file, skipped);
    if (content === null) continue;
    const perRule = {};
    for (const rule of rules) {
      perRule[rule.id] = evidenceInFile(file, content, rule);
    }
    scanned.push({ file, perRule });
  }
  const observations = rules.map((rule) => {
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
    return describe(rule, status, evidence, excluded);
  });
  return {
    scanned: { configFiles: scanned.length, skipped },
    observations,
    notes: [
      'Reads local configuration and source files only. Runtime state (for example `sshd -T`, an OpenSSL provider loaded at run time, or a platform default that no file mentions) is out of scope.',
      'not-observed means the token was not in the files read. It does not mean the algorithm is disabled.',
      'Names are reported as found. This reader makes no statement about the security of any named algorithm.',
      'NGCC entries cite public cryptanalysis. Cost figures are the authors\' estimates; this tool did not reproduce them, and an entry is not a verdict that the algorithm is broken in any particular deployment.',
      'Curve rows cite dated external constraints. A constraint is a rule with a scope and a date, not a compliance verdict for this tree.',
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
    if (o.source) {
      out.push('  source: ' + o.source.type + ' ' + o.source.id + ' — ' + o.source.title);
      out.push('  attack (authors): ' + o.attack);
      out.push('  cost (authors, not reproduced): ' + o.cost_claim);
      out.push('  boundary: ' + o.boundary);
    }
    for (const c of o.constraints || []) {
      out.push('  constraint ' + c.id + ' (' + c.date + '): ' + c.summary);
      out.push('    scope: ' + c.scope);
      if (c.applies_to) out.push('    applies to: ' + c.applies_to);
      if (c.evidence_level) out.push('    evidence: ' + c.evidence_level);
      if (c.roadmap_note) out.push('    roadmap: ' + c.roadmap_note);
    }
    if (o.note) out.push('  note: ' + o.note);
    if (o.hint) out.push('  hint: ' + o.hint);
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

module.exports = {
  RULES, CURVE_GROUPS, observe, render, isConfigCandidate, evidenceInFile,
  readCandidate, walk, classifyToken, isNegatedAt, nameAt, loadIntel, buildCatalogRules,
};
