'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// Java JCE/JCA getInstance() coverage for #216.
//
// The scanner maps literals from six families (Cipher, MessageDigest,
// KeyPairGenerator, Signature, KeyGenerator, Mac) to existing metadata
// entries. Unknown names are skipped rather than guessed; Mac.getInstance
// is parsed, but HmacSHA256 has no metadata today and must stay absent.

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SCAN = path.join(ROOT, 'cbom-scan.cjs');
const FIXTURES = path.join(ROOT, 'fixtures', 'java');

function withDir(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-java-'));
  try {
    for (const [name, body] of Object.entries(files)) {
      const full = path.join(dir, name);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, body, 'utf-8');
    }
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function scan(dir) {
  const r = spawnSync(process.execPath, [SCAN, '--dir', dir], { encoding: 'utf-8' });
  assert.strictEqual(r.status, 0, `exit=${r.status} stderr=${r.stderr}`);
  assert.ok(!/TypeError|RangeError/.test(r.stderr), `不应出现未捕获异常: ${r.stderr}`);
  return JSON.parse(r.stdout);
}

function occurrences(bom) {
  const out = {};
  for (const c of bom.components) {
    out[c.name] = (c.evidence && c.evidence.occurrences ? c.evidence.occurrences : [])
      .map((o) => ({ location: o.location, line: o.line, symbol: o.symbol }));
  }
  return out;
}

test('Java fixtures: six JCE families map to metadata with exact file lines and symbols', () => {
  const bom = scan(FIXTURES);
  assert.deepStrictEqual(
    bom.components.map((c) => c.name).sort(),
    ['AES', 'AES-GCM', 'DES', 'ECDSA', 'MD5', 'RSA', 'SHA-256'],
  );
  assert.deepStrictEqual(occurrences(bom), {
    AES: [
      { location: 'KeyGeneratorExample.java', line: 5, symbol: 'AES' },
    ],
    'AES-GCM': [
      { location: 'CipherExample.java', line: 5, symbol: 'AES/GCM/NoPadding' },
    ],
    DES: [
      { location: 'CipherExample.java', line: 9, symbol: 'DES/ECB/PKCS5Padding' },
    ],
    ECDSA: [
      { location: 'SignatureExample.java', line: 9, symbol: 'SHA256withECDSA' },
    ],
    MD5: [
      { location: 'MessageDigestExample.java', line: 5, symbol: 'MD5' },
    ],
    RSA: [
      { location: 'KeyPairGeneratorExample.java', line: 5, symbol: 'RSA' },
      { location: 'SignatureExample.java', line: 5, symbol: 'SHA256withRSA' },
    ],
    'SHA-256': [
      { location: 'MessageDigestExample.java', line: 9, symbol: 'SHA-256' },
    ],
  });
});

test('Java fixtures: DES/ECB/PKCS5Padding lands on DES with deprecated status', () => {
  const bom = scan(FIXTURES);
  const des = bom.components.find((c) => c.name === 'DES');
  assert.ok(des, 'DES 组件应存在');
  assert.strictEqual(des.cryptoProperties.algorithmProperties.primitive, 'block-cipher');
  const props = Object.fromEntries(des.properties.map((p) => [p.name, p.value]));
  assert.strictEqual(props['fibemate:implementationLanguages'], 'java');
  assert.strictEqual(props['fibemate:testingStatus'], 'deprecated');
  assert.strictEqual(props['fibemate:quantumSecurity:level'], 'vulnerable');
});

test('Java fixtures: Mac.getInstance("HmacSHA256") is recognised but skipped, not SHA-256', () => {
  const bom = scan(FIXTURES);
  const macHits = bom.components.flatMap((c) => (c.evidence.occurrences || [])
    .filter((o) => o.location === 'MacExample.java')
    .map((o) => ({ name: c.name, line: o.line, symbol: o.symbol })));
  assert.deepStrictEqual(macHits, [], '回退名称不可被猜成 SHA-256 或其它组件');
  assert.ok(!bom.components.some((c) => /HMAC/i.test(c.name)), '不新增 HMAC 元数据条目');
});

test('Java fixtures: commented-out calls produce no components', () => {
  const file = path.join(FIXTURES, 'CommentOnlyExample.java');
  const source = fs.readFileSync(file, 'utf-8');
  assert.ok(source.includes('Cipher.getInstance("AES/GCM/NoPadding")'), '负例 fixture 应保留被注释的调用文本');
  const bom = scan(FIXTURES);
  const hits = bom.components.flatMap((c) => (c.evidence.occurrences || [])
    .filter((o) => o.location === 'CommentOnlyExample.java'));
  assert.deepStrictEqual(hits, [], '注释不得产生组件');
});

test('unknown JCE algorithm names are skipped rather than guessed', () => {
  withDir(
    {
      'Unknown.java': [
        'class Unknown {',
        '  Object one() throws Exception { return Cipher.getInstance("AES/XYZ/NoPadding"); }',
        '  Object two() throws Exception { return MessageDigest.getInstance("BLAKE3"); }',
        '  Object three() throws Exception { return Signature.getInstance("SHA256withFOO"); }',
        '  Object four() throws Exception { return KeyGenerator.getInstance("HmacSHA256"); }',
        '  Object five() throws Exception { return Cipher.getInstance("FOO/ECB/NoPadding"); }',
        '}',
      ].join('\n'),
    },
    (dir) => {
      const bom = scan(dir);
      assert.deepStrictEqual(bom.components, [], '未知名称必须跳过，不得映射到相近算法');
    },
  );
});

test('package-qualified JCE receiver is read too', () => {
  withDir(
    {
      'Qualified.java': 'class Qualified { Object one() throws Exception { return javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding"); } }\n',
    },
    (dir) => {
      const bom = scan(dir);
      const names = bom.components.map((c) => c.name);
      assert.deepStrictEqual(names, ['DES']);
    },
  );
});
