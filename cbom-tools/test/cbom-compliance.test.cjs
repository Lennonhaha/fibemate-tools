// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫

'use strict';

// Tests for cbom-compliance.cjs.
//
// Two things are being protected here, and only one of them is arithmetic:
//
//   1. The bucket mapping, including the case that motivated the module:
//      SM4 is `quantumSecurity: weak` and still an approved algorithm. A test
//      that only checks "weak algorithms are flagged" would lock in the bug.
//   2. The words. A report that says "合规" when the scan found nothing is
//      worse than no report, so the empty-BOM case is asserted to say the
//      opposite in plain Chinese.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const CLI = path.join(__dirname, '..', 'cbom-compliance.cjs');

const {
  verdicts,
  classify,
  familyOf,
  collect,
  summarise,
  renderMarkdown,
  scanPrivateKeyBlocks,
  cell,
} = require('../cbom-compliance.cjs');

const { lookupMeta } = require('../cbom-scan.cjs');

function comp(name, extras) {
  const e = extras || {};
  return {
    type: 'cryptographic-asset',
    name,
    'bom-ref': 'crypto:' + name,
    cryptoProperties: e.cryptoProperties,
    properties: e.properties,
    evidence: {
      identity: [{ field: 'name', confidence: 0.9, concludedValue: name, methods: [{ technique: 'source-code-analysis', confidence: 0.9 }] }],
      occurrences: e.occurrences || [{ location: 'app.js', line: 1, symbol: name }],
    },
  };
}

function bom(components) {
  return { bomFormat: 'CycloneDX', specVersion: '1.7', version: 1, metadata: { timestamp: '2026-01-01T00:00:00.000Z' }, components };
}

test('approved algorithms are approved, including the quantum-weak ones', () => {
  // The trap: metadata marks SM3/SM4 `quantumSecurity: weak`. If classify()
  // ever starts reading that field, this assertion is what stops it.
  assert.equal(classify('SM2', lookupMeta('SM2')).bucket, 'approved');
  assert.equal(classify('SM3', lookupMeta('SM3')).bucket, 'approved');
  assert.equal(classify('SM4', lookupMeta('SM4')).bucket, 'approved');
  assert.equal(lookupMeta('SM4').quantumSecurity.level, 'weak', 'precondition: the two axes disagree on SM4');
});

test('post-quantum families are not approved, and are labelled as PQC', () => {
  const r = classify('ML-KEM-768', lookupMeta('ML-KEM-768'));
  assert.equal(r.bucket, 'not_approved');
  assert.equal(r.pqc, true);
  assert.equal(classify('Falcon', lookupMeta('Falcon')).pqc, true);
});

test('broken algorithms are deprecated, by name and by metadata', () => {
  assert.equal(classify('MD5', lookupMeta('MD5')).bucket, 'deprecated');
  assert.equal(classify('SHA-1', lookupMeta('SHA-1')).bucket, 'deprecated');
  // No policy entry: falls through to certificationLevel.
  assert.equal(classify('Blowfish', lookupMeta('Blowfish')).bucket, 'deprecated');
});

test('foreign-but-not-broken algorithms are not_approved', () => {
  assert.equal(classify('RSA', lookupMeta('RSA')).bucket, 'not_approved');
  assert.equal(classify('AES-GCM', lookupMeta('AES-GCM')).bucket, 'not_approved');
  assert.equal(classify('SHA-256', lookupMeta('SHA-256')).bucket, 'not_approved');
});

test('constructs are neither approved nor non-approved', () => {
  assert.equal(classify('NTT', lookupMeta('NTT')).bucket, 'construct');
  assert.equal(classify('Double-Ratchet', lookupMeta('Double-Ratchet')).bucket, 'construct');
});

test('a name with no metadata is unknown, never approved', () => {
  const r = classify('Totally-New-Cipher-9000', null);
  assert.equal(r.bucket, 'unknown');
});

test('familyOf strips one parameter suffix and the slash form', () => {
  assert.equal(familyOf('ML-DSA-65'), 'ML-DSA');
  assert.equal(familyOf('AES-GCM'), 'AES');
  assert.equal(familyOf('P-256/ECDH'), 'P-256');
  assert.equal(familyOf('secp256k1'), 'secp256k1');
  assert.equal(familyOf('SM4'), 'SM4');
});

test('markdown cells escape the escape character before the delimiter', () => {
  // `a\|b` must not render as `a\` + cell break. Escaping only the pipe leaves
  // a trailing backslash that re-opens exactly the hole it was meant to close.
  const raw = cell('a\\|b');
  assert.equal(raw, 'a\\\\\\|b');
  assert.ok(!/(^|[^\\])\|/.test(raw), 'no unescaped pipe may survive');
  assert.equal(cell('line\nbreak'), 'line break');
});

test('collect reads occurrences, the cap, and the deprecated property', () => {
  const rows = collect(bom([
    comp('SM4'),
    comp('MD5', { properties: [{ name: 'fibemate:testingStatus', value: 'deprecated' }] }),
    comp('Keccak', { properties: [{ name: 'fibemate:occurrenceCountAtLeast', value: '57' }] }),
  ]));
  const byName = Object.fromEntries(rows.map((r) => [r.name, r]));
  assert.equal(byName.MD5.bucket, 'deprecated');
  assert.equal(byName.Keccak.truncatedAt, 57);
  assert.equal(byName.SM4.count, 1);
});

test('summarise counts algo and evidence separately', () => {
  const s = summarise(bom([
    comp('SM4', { occurrences: [{ location: 'a.js', line: 1, symbol: 'sm4' }, { location: 'b.js', line: 2, symbol: 'sm4' }] }),
    comp('RSA'),
  ]), {});
  assert.equal(s.componentCount, 2);
  assert.equal(s.counts.approved, 1);
  assert.equal(s.counts.not_approved, 1);
  assert.equal(s.occurrences.approved, 2);
});

test('an empty CBOM says "not found", not "compliant"', () => {
  const md = renderMarkdown(summarise(bom([]), {}));
  assert.match(md, /没有密码资产/);
  assert.match(md, /不是「合规」，是「没扫到」/);
  assert.match(md, /算法维度未见需要整改的项/);
  assert.match(md, /这不等于合规/);
});

test('the report states the two-axis caveat and the key-length limit', () => {
  const md = renderMarkdown(summarise(bom([comp('SM4'), comp('RSA')]), {}));
  assert.match(md, /两个正交的轴/);
  assert.match(md, /不识别密钥长度/);
  assert.ok(md.includes('RSA'), 'RSA row must be present');
  // The caveat mentions RSA-1024 by name; a finding row must not, because the
  // scan never measured a key size.
  assert.ok(!/^\|\s*RSA-1024\s*\|/m.test(md), 'must not invent a key size it did not measure');
});

test('PEM scanning finds private keys, ignores certificates, skips node_modules', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-pem-'));
  try {
    fs.writeFileSync(path.join(dir, 'dev.pem'), 'x\n-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n');
    fs.writeFileSync(path.join(dir, 'cert.pem'), '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n');
    fs.writeFileSync(path.join(dir, 'blob.bin'), Buffer.from([0, 1, 2, 3, 0, 255]));
    fs.mkdirSync(path.join(dir, 'node_modules'));
    fs.writeFileSync(path.join(dir, 'node_modules', 'vendored.pem'), '-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n');

    const r = scanPrivateKeyBlocks(dir);
    assert.equal(r.found.length, 1, 'exactly the developer key, not the cert, not the vendored one');
    assert.equal(r.found[0].location, 'dev.pem');
    assert.equal(r.found[0].line, 2);
    assert.equal(r.found[0].label, 'RSA PRIVATE KEY');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the report refuses to claim a PEM scan it did not run', () => {
  const withPem = renderMarkdown(summarise(bom([comp('SM4')]), {
    pem: { root: 'proj', scannedFiles: 3, found: [{ location: 'keys/dev.pem', line: 1, label: 'RSA PRIVATE KEY' }], skipped: [] },
  }));
  assert.match(withPem, /命中 PEM 私钥块 \| 1/);
  assert.ok(withPem.includes('keys/dev.pem:1'));

  const withoutPem = renderMarkdown(summarise(bom([comp('SM4')]), {}));
  assert.match(withoutPem, /未执行/);
});

test('reproduce block matches the flags the CLI actually accepts', () => {
  const md = renderMarkdown(summarise(bom([comp('SM4')]), {}));
  assert.ok(md.includes('cbom-tools compliance --bom'));
  assert.ok(md.includes('--out'));
});

// ── CLI contract ────────────────────────────────────────────────────
// The exit codes are part of the interface: 2 for misuse (a typo must not read
// as a clean run), 0 only when a report was actually produced.

function runCli(args) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

test('CLI writes both formats and exits 0', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-cli-'));
  try {
    const bomPath = path.join(dir, 'cbom.json');
    fs.writeFileSync(bomPath, JSON.stringify(bom([comp('SM4'), comp('RSA')])));

    const md = runCli(['--bom', bomPath, '--out', path.join(dir, 'r.md')]);
    assert.equal(md.code, 0);
    assert.match(fs.readFileSync(path.join(dir, 'r.md'), 'utf8'), /密码应用合规自查报告/);

    const js = runCli(['--bom', bomPath, '--format', 'json']);
    assert.equal(js.code, 0);
    const parsed = JSON.parse(js.stdout);
    assert.equal(parsed.componentCount, 2);
    assert.equal(parsed.counts.approved, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI treats misuse as exit 2, not as an empty report', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-cli-bad-'));
  try {
    const notBom = path.join(dir, 'not-a-bom.json');
    fs.writeFileSync(notBom, JSON.stringify({ hello: 'world' }));
    const badJson = path.join(dir, 'broken.json');
    fs.writeFileSync(badJson, '{ nope');

    assert.equal(runCli([]).code, 2, 'no --bom');
    assert.equal(runCli(['--bom', path.join(dir, 'missing.json')]).code, 2, 'unreadable bom');
    assert.equal(runCli(['--bom', badJson]).code, 2, 'invalid json');
    assert.equal(runCli(['--bom', notBom]).code, 2, 'not CycloneDX');
    assert.equal(runCli(['--bom', notBom, '--format', 'xml']).code, 2, 'unknown format');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI rejects a --dir that is not a directory', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-cli-dir-'));
  try {
    const bomPath = path.join(dir, 'cbom.json');
    fs.writeFileSync(bomPath, JSON.stringify(bom([comp('SM4')])));
    const notDir = path.join(dir, 'file.txt');
    fs.writeFileSync(notDir, 'x');
    assert.equal(runCli(['--bom', bomPath, '--dir', path.join(dir, 'nope')]).code, 2);
    assert.equal(runCli(['--bom', bomPath, '--dir', notDir]).code, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ── three judgements, and the one that must stay unanswered ──────────

test('the three judgements exist and cover the three questions a 密评 reviewer asks', () => {
  const s = summarise(bom([comp('SM4')]), {});
  const v = verdicts(s);
  assert.deepEqual(Object.keys(v).sort(), ['hardcoded', 'storage', 'strength']);
  for (const k of ['strength', 'hardcoded', 'storage']) {
    assert.match(v[k].verdict, /^(合规|建议整改|高风险|无法判定)$/, k + ' invented a fifth verdict');
    assert.ok(v[k].why.length > 10, k + ' states a verdict without saying why');
  }
});

test('storage boundary is 无法判定, always: a list of algorithms cannot see a data flow', () => {
  // This is the guard against the most tempting lie in the report. "Encrypted
  // storage boundary" sounds like something an inventory could answer, and a
  // reviewer will ask. It cannot: CBOM knows which algorithms the tree mentions,
  // not which fields land on disk, or whether keys and ciphertext share a place.
  for (const components of [[comp('SM4')], [comp('MD5')], [comp('RSA')], []]) {
    const v = verdicts(summarise(bom(components), {}));
    assert.equal(v.storage.verdict, '无法判定');
    assert.match(v.storage.why, /数据分类分级|数据流/);
  }
});

test('algorithm strength moves with what is actually in the tree', () => {
  assert.equal(verdicts(summarise(bom([comp('SM2'), comp('SM3')]), {})).strength.verdict, '合规');
  assert.equal(verdicts(summarise(bom([comp('AES-GCM')]), {})).strength.verdict, '建议整改');
  assert.equal(verdicts(summarise(bom([comp('AES-GCM'), comp('MD5')]), {})).strength.verdict, '高风险');
  // MD5 outranks AES-GCM: one abolished algorithm is not traded against a
  // migration item.
  assert.match(verdicts(summarise(bom([comp('MD5'), comp('SM4')]), {})).strength.why, /已废止/);
  // Nothing scanned is not "compliant".
  assert.equal(verdicts(summarise(bom([]), {})).strength.verdict, '无法判定');
});

test('hardcoded risk distinguishes "not scanned" from "scanned and clean"', () => {
  const notScanned = verdicts(summarise(bom([comp('SM4')]), {}));
  assert.equal(notScanned.hardcoded.verdict, '无法判定');
  assert.match(notScanned.hardcoded.why, /--dir/);

  const clean = verdicts(summarise(bom([comp('SM4')]), { pem: { root: '.', scannedFiles: 12, found: [] } }));
  assert.equal(clean.hardcoded.verdict, '合规');
  assert.match(clean.hardcoded.why, /hex\/base64|仅此一类/);

  const found = verdicts(summarise(bom([comp('SM4')]), { pem: { root: '.', scannedFiles: 12, found: [{ location: 'k.pem', line: 1, label: 'RSA PRIVATE KEY' }] } }));
  assert.equal(found.hardcoded.verdict, '高风险');
  assert.match(found.hardcoded.why, /轮换/);
});

test('the rendered report carries the three blocks and their verdicts', () => {
  const md = renderMarkdown(summarise(bom([comp('SM2'), comp('SM4')]), {}));
  assert.match(md, /## 三、三项判定/);
  assert.match(md, /### 3\.1 算法强度/);
  assert.match(md, /### 3\.2 硬编码风险/);
  assert.match(md, /### 3\.3 加密存储边界/);
  assert.equal((md.match(/\*\*结论：/g) || []).length, 3, 'one conclusion per block, or the table and the prose disagree');
  assert.match(md, /`无法判定` 不是委婉的「通过」/);
  assert.match(md, /## 四、汇总/);
  assert.match(md, /## 七、未评估项（需人工确认）/);
  assert.match(md, /见第七节未评估项/);
});

// ── External constraint association (E-005) ──────────────────────────
// These tests protect the qualifiers, not just the matches. A rule that
// matches P-256 but drops "analyst interpretation" in its output would turn
// an unverified reading into a claim we never made.

const { externalConstraints, EXTERNAL_CONSTRAINTS } = require('../cbom-compliance.cjs');

function curveComp(name, curve, ellipticCurve) {
  return comp(name, {
    cryptoProperties: {
      algorithmProperties: { primitive: 'key-agree', curve: curve, ellipticCurve: ellipticCurve },
    },
  });
}

test('P-256 associates with the analyst interpretation and the reported 2027 trust change', () => {
  const rows = collect(bom([curveComp('EC-P-256', 'P-256', 'nist/P-256')]));
  const ext = externalConstraints(rows);
  const ids = ext.map((e) => e.id);
  assert.ok(ids.includes('EC-256-INTERPRETATION'));
  assert.ok(ids.includes('CERT-TRUST-2027'));
  const interp = ext.find((e) => e.id === 'EC-256-INTERPRETATION');
  assert.equal(interp.evidence, '分析机构解读，非官方确认');
  assert.match(interp.notConcluded, /不得写成/);
  const trust = ext.find((e) => e.id === 'CERT-TRUST-2027');
  assert.equal(trust.evidence, '媒体转述，官方公告未取得');
});

test('P-384 and P-521 associate only with the CNSA procurement exception', () => {
  for (const [curve, enumName] of [['P-384', 'nist/P-384'], ['P-521', 'nist/P-521']]) {
    const rows = collect(bom([curveComp('EC-' + curve, curve, enumName)]));
    const ext = externalConstraints(rows);
    assert.deepEqual(ext.map((e) => e.id), ['CNSA-20-PROCUREMENT'], curve);
  }
});

test('a component with no recorded curve is never associated by curve rules', () => {
  const rows = collect(bom([comp('ECDH')]));
  assert.equal(rows[0].curve, '');
  assert.equal(externalConstraints(rows).length, 0);
});

test('X25519 and Ed25519 get the interpretation label, not the P-256 certificate rule', () => {
  for (const [name, enumName] of [['X25519', 'other/Curve25519'], ['EdDSA-Ed25519', 'other/Ed25519']]) {
    const rows = collect(bom([curveComp(name, name === 'X25519' ? 'X25519' : 'Ed25519', enumName)]));
    const ids = externalConstraints(rows).map((e) => e.id);
    assert.ok(ids.includes('EC-256-INTERPRETATION'), name);
    assert.ok(!ids.includes('CERT-TRUST-2027'), name);
  }
});

test('PQC components carry Cloudflare 2027 as an official, scoped claim', () => {
  const rows = collect(bom([comp('ML-KEM-768')]));
  const ext = externalConstraints(rows);
  assert.ok(ext.some((e) => e.id === 'PQC-2027-DEADLINE'));
  const cf = ext.find((e) => e.id === 'PQC-2027-DEADLINE');
  assert.equal(cf.evidence, '官方确认');
  assert.match(cf.notConcluded, /不是行业统一截止期/);
});

test('every external constraint rule states a non-conclusion', () => {
  for (const rule of EXTERNAL_CONSTRAINTS) {
    assert.ok(rule.evidence && rule.basis && rule.notConcluded, rule.id);
  }
});

test('the rendered report carries evidence levels next to each association', () => {
  const s = summarise(bom([curveComp('EC-P-256', 'P-256', 'nist/P-256')]), {});
  const md = renderMarkdown(s);
  assert.match(md, /## 八、外部约束关联/);
  assert.match(md, /分析机构解读，非官方确认/);
  assert.match(md, /不得写成「NSA 宣布 P-256 不安全」/);
});
