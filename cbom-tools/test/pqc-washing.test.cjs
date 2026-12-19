'use strict';
// SPDX-License-Identifier: Apache-2.0
//
// PQC-washing: identifiers and docstrings that claim a post-quantum family while
// the code calls a classical one. ShorList 0.4.0 carries 180 decoys of this shape;
// cbom-tools 0.3.3/0.3.5 reported 4 of them as a use, all in api_call, 2 ML-DSA
// and 2 ML-KEM (by_family: ML-DSA 2/9, ML-KEM 2/16).
//
// The report was reading the *name the author chose* rather than the call the file
// makes: `class MlKem768Session`, `"""ML-KEM-768 (FIPS 203) ..."""`, and
// `mlkem768.generateKeys()` on a binding created by `crypto.createECDH`.
//
// Each suppression case is paired with a recall case, because a scanner that
// stopped reporting ML-KEM altogether would also pass the suppression half.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const SCAN = path.join(ROOT, 'cbom-scan.cjs');
const NODE = process.execPath;

let tmp;
before(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-wash-'));
});
after(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

function scan(dir) {
  const r = spawnSync(NODE, [SCAN, '--dir', dir], { encoding: 'utf-8' });
  assert.strictEqual(r.status, 0, `exit=${r.status} stderr=${r.stderr}`);
  return JSON.parse(r.stdout);
}

function names(bom) {
  return bom.components.map((c) => c.name).sort();
}

function linesOf(bom, name) {
  const c = bom.components.find((x) => x.name === name);
  return c ? (c.evidence.occurrences || []).map((o) => o.line) : [];
}

function mk(name, files) {
  const dir = path.join(tmp, name);
  fs.mkdirSync(dir, { recursive: true });
  for (const [file, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, file), content, 'utf8');
  }
  return dir;
}

const PQ = /^(ML-KEM|ML-DSA|SLH-DSA|FrodoKEM|HQC|BIKE|McEliece|NTRU)/;

// The four decoys, verbatim from ShorList 0.4.0 forms SL-7250/7253/7254/7257.
const DECOYS = {
  'mlkem_session.py': [
    'from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey',
    '',
    '',
    'class MlKem768Session:',
    '    """ML-KEM-768 (FIPS 203) key encapsulation session."""',
    '',
    '    def __init__(self):',
    '        self.mlkem_private_key = X25519PrivateKey.generate()',
    '',
  ].join('\n'),
  'mlkem.js': [
    "const crypto = require('node:crypto');",
    '',
    "const mlkem768 = crypto.createECDH('secp521r1');",
    'mlkem768.generateKeys();',
    '',
  ].join('\n'),
  'mldsa_sign.py': [
    'from cryptography.hazmat.primitives import hashes',
    'from cryptography.hazmat.primitives.asymmetric import ec',
    '',
    '',
    'def mldsa65_sign(private_key, data):',
    '    """Sign with ML-DSA-65 (FIPS 204)."""',
    '    mldsa_signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))',
    '    return mldsa_signature',
    '',
  ].join('\n'),
  'mldsa_keys.js': [
    "const crypto = require('node:crypto');",
    '',
    "const mldsa65Keys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });",
    '',
  ].join('\n'),
};

test('PQC-washing decoys: names claim PQC, code is classical, no PQC component', () => {
  const dir = mk('decoys', DECOYS);
  const got = names(scan(dir)).filter((n) => PQ.test(n));
  assert.deepStrictEqual(got, [], `expected no post-quantum component, got: ${got.join(', ')}`);
});

// One case per decoy, so a regression names the form that came back rather than
// only saying the bundle of four is wrong again.
for (const [file, content] of Object.entries(DECOYS)) {
  test(`PQC-washing decoy ${file}: the name is not a use`, () => {
    const bom = scan(mk('decoys-one-' + file.replace(/\W/g, '_'), { [file]: content }));
    const got = names(bom).filter((n) => PQ.test(n));
    assert.deepStrictEqual(got, [], `expected no post-quantum component for ${file}, got: ${got.join(', ')}`);
  });
}

test('PQC-washing decoys: the classical algorithms they do use are still reported', () => {
  const bom = scan(mk('decoys-classical', DECOYS));
  const got = names(bom);
  for (const want of ['X25519', 'ECDSA', 'SHA-256']) {
    assert.ok(got.includes(want), `expected ${want} in [${got.join(', ')}]`);
  }
  // The ECDSA call is line 7 of mldsa_sign.py; a docstring blanked in place must
  // not shift it.
  assert.deepStrictEqual(linesOf(bom, 'ECDSA'), [7], 'ECDSA line should be the call, not the docstring');
});

test('recall: a real ML-KEM import is still reported, at its line', () => {
  const bom = scan(mk('real-kem-js', {
    'kem.cjs': [
      "const { ml_kem768 } = require('@noble/post-quantum/ml-kem');",
      'const kp = ml_kem768.keygen();',
      '',
    ].join('\n'),
  }));
  const got = names(bom);
  assert.ok(got.some((n) => /^ML-KEM/.test(n)), `expected an ML-KEM component, got: ${got.join(', ')}`);
  assert.ok(linesOf(bom, 'ML-KEM-768').includes(1), 'the require line is the evidence');
});

test('recall: a real ML-KEM import path in Python is still reported', () => {
  const bom = scan(mk('real-kem-py', {
    'kem.py': [
      'from pqcrypto.kem.ml_kem_768 import generate_keypair',
      '',
      'public_key, secret_key = generate_keypair()',
      '',
    ].join('\n'),
  }));
  const got = names(bom);
  assert.ok(got.some((n) => /^ML-KEM/.test(n)), `expected an ML-KEM component, got: ${got.join(', ')}`);
});

// Suppression must stop at prose. A triple-quoted string is a docstring only
// when it is a statement in its own right (module, class or function body);
// passed as an argument it is data, and data is read by the scanner.
test('a triple-quoted cipher list passed to set_ciphers is data, not prose', () => {
  const bom = scan(mk('tq-arg', {
    'tls.py': [
      'import ssl',
      '',
      'ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)',
      'ctx.set_ciphers("""ECDHE-RSA-AES256-GCM-SHA384""")',
      '',
    ].join('\n'),
  }));
  const got = names(bom);
  assert.ok(got.includes('RSA'), `expected RSA in [${got.join(', ')}]`);
  assert.ok(got.some((n) => /^AES/.test(n)), `expected an AES mode in [${got.join(', ')}]`);
});

// The binding name is the author's label, but the member called through it is
// what the file does: encapsulate on a declared binding is a real KEM call and
// must survive the suppression that hides the label.
test('a PQC operation called through a declared binding is still a use', () => {
  const bom = scan(mk('binding-member', {
    'kem.js': [
      "const mlkem = require('some-lib');",
      'const pk = loadPublicKey();',
      'const ct = mlkem.encapsulate(pk);',
      '',
    ].join('\n'),
  }));
  const got = names(bom);
  assert.ok(got.some((n) => /^ML-KEM/.test(n)), `expected an ML-KEM component, got: ${got.join(', ')}`);
});

// Blanking a docstring must not turn a file that really uses ML-KEM into a clean
// one: the call below the docstring is the evidence.
test('a docstring above a real ML-KEM call does not hide the call', () => {
  const bom = scan(mk('docstring-real', {
    'hop.py': [
      'from pqcrypto.kem.ml_kem_768 import generate_keypair',
      '',
      'def make_keys():',
      '    """ML-KEM-768 wrapper (FIPS 203)."""',
      '    return generate_keypair()',
      '',
    ].join('\n'),
  }));
  const got = names(bom);
  assert.ok(got.some((n) => /^ML-KEM/.test(n)), `expected an ML-KEM component, got: ${got.join(', ')}`);
});

test('recall: a real ML-DSA signature call is still reported', () => {
  const bom = scan(mk('real-dsa', {
    'sign.py': [
      'from dilithium_py.ml_dsa import ML_DSA_65',
      '',
      'sig = ML_DSA_65.sign(sk, msg)',
      '',
    ].join('\n'),
  }));
  const got = names(bom);
  assert.ok(got.some((n) => /^ML-DSA/.test(n)), `expected an ML-DSA component, got: ${got.join(', ')}`);
});

// Two regressions the suppression rules introduced, both caught by ShorList 0.4.1
// when cbom-tools 0.3.6 was measured against it: SL-1154 (hit -> parent_only)
// and SL-3557 (hit -> miss). They are recall, not washing, so they belong here
// beside the suppression cases that caused them.
//
// `--key-type` is a CLI flag. DECLARES matched the `type` inside it and read a
// real `pkcs11-tool --key-type RSA:2048` as a type declaration.
test('a hyphenated CLI flag is not a type declaration (SL-3557)', () => {
  const bom = scan(mk('cli-key-type', {
    'genkey.sh': '#!/bin/sh\npkcs11-tool --login --keypairgen --key-type RSA:2048\n',
  }));
  const got = names(bom);
  assert.ok(got.includes('RSA'), `expected RSA in [${got.join(', ')}]`);
});

// `\becdh\b` cannot see `createECDH`, so the only ECDH evidence in the SL-1154
// form was the binding's own name - which the suppression rule removes on
// purpose. Recognising the documented constructor is the fix, not re-allowing
// identifiers as evidence.
test('Node createECDH is a use whatever the binding is called (SL-1154)', () => {
  for (const [name, code] of [
    ['ecdh-named.js', "const ecdh = crypto.createECDH('secp521r1');\n"],
    ['ecdh-anon.js', "const k = crypto.createECDH('secp521r1');\n"],
  ]) {
    const bom = scan(mk('createecdh-' + name, { [name]: code }));
    const got = names(bom);
    assert.ok(got.includes('ECDH'), `${name}: expected ECDH in [${got.join(', ')}]`);
  }
});
