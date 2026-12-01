// SPDX-License-Identifier: Apache-2.0
'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const SCAN_SCRIPT = path.join(__dirname, '..', 'cbom-scan.cjs');
const DEFS = path.join(__dirname, 'fixtures', 'cryptography-defs.schema.json');
const ELLIPTIC_CURVES = new Set(
  JSON.parse(fs.readFileSync(DEFS, 'utf-8')).definitions.ellipticCurvesEnum.enum
);

const SOURCE = [
  'const a = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });',
  'const b = "secp384r1";',
  'const c = "x25519";',
  'const d = "X448";',
  'const e = "ML-KEM-768";',
  'const f = "ML-DSA-65";',
  'const g = "ffdhe2048";',
  'const h = "EdDSA-Ed25519";',
  'const i = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";',
].join('\n');

function scan(spec) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-paramset-'));
  fs.writeFileSync(path.join(dir, 'a.js'), SOURCE, 'utf8');
  const out = path.join(dir, 'cbom.json');
  execFileSync('node', [SCAN_SCRIPT, '--dir', dir, '--out', out, '--spec', spec], {
    stdio: 'pipe',
    timeout: 20000,
  });
  const bom = JSON.parse(fs.readFileSync(out, 'utf-8'));
  const byName = new Map(bom.components.map((c) => [c.name, c]));
  return { bom, byName };
}

const ap = (comp) => (comp.cryptoProperties && comp.cryptoProperties.algorithmProperties) || {};

describe('parameter set and curve (1.7)', () => {
  const { bom, byName } = scan('1.7');

  it('reads a curve name from the identifier that stated it', () => {
    assert.equal(ap(byName.get('EC-P-256')).curve, 'P-256');
    assert.equal(ap(byName.get('EC-secp384r1')).curve, 'secp384r1');
  });

  it('maps the curve to the enumeration member, including namespaced families', () => {
    assert.equal(ap(byName.get('EC-P-256')).ellipticCurve, 'nist/P-256');
    assert.equal(ap(byName.get('EC-secp384r1')).ellipticCurve, 'secg/secp384r1');
  });

  it('names the curve behind a Montgomery identifier instead of inventing one', () => {
    // RFC 7748 names the function; the curve is Curve25519. Both are stated
    // here because the scanner saw `x25519`, and `curve` is free text while
    // `ellipticCurve` must be an enumeration member.
    assert.equal(ap(byName.get('X25519')).curve, 'X25519');
    assert.equal(ap(byName.get('X25519')).ellipticCurve, 'other/Curve25519');
    assert.equal(ap(byName.get('X448')).ellipticCurve, 'other/Curve448');
    assert.equal(ap(byName.get('EdDSA-Ed25519')).curve, 'Ed25519');
    assert.equal(ap(byName.get('EdDSA-Ed25519')).ellipticCurve, 'other/Ed25519');
  });

  it('takes the parameter set from the identifier, not from a guess', () => {
    assert.equal(ap(byName.get('ML-KEM-768')).parameterSetIdentifier, '768');
    assert.equal(ap(byName.get('ML-DSA-65')).parameterSetIdentifier, '65');
    assert.equal(ap(byName.get('DH-ffdhe2048')).parameterSetIdentifier, '2048');
  });

  it('leaves an algorithm without a stated parameter set alone', () => {
    // AES appears in a suite name that does state 256, but that is the key
    // size of the cipher suite, not of every AES use in the tree. The
    // component is named `AES`; claiming 256 from `AES` alone would be a
    // number the identifier did not give.
    const aes = byName.get('AES');
    assert.ok(aes, 'AES component expected');
    assert.equal(ap(aes).parameterSetIdentifier, undefined);
    assert.equal(ap(aes).curve, undefined);
  });

  it('emits only enumeration members', () => {
    let seen = 0;
    for (const c of bom.components) {
      const v = ap(c).ellipticCurve;
      if (v === undefined) continue;
      seen++;
      assert.ok(ELLIPTIC_CURVES.has(v), `not in ellipticCurvesEnum: ${v}`);
    }
    assert.ok(seen > 0, 'no ellipticCurve emitted at all');
  });
});

describe('parameter set and curve under 1.6', () => {
  const { byName } = scan('1.6');

  it('keeps the fields 1.6 defines', () => {
    assert.equal(ap(byName.get('EC-P-256')).curve, 'P-256');
    assert.equal(ap(byName.get('ML-KEM-768')).parameterSetIdentifier, '768');
  });

  it('drops ellipticCurve, which 1.6 does not define', () => {
    for (const name of ['EC-P-256', 'X25519', 'EdDSA-Ed25519']) {
      assert.equal(ap(byName.get(name)).ellipticCurve, undefined, name);
    }
  });
});
