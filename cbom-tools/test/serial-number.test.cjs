#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

/**
 * E3 of the CBOM minimum-elements work: `serialNumber`.
 *
 * Two failure modes this locks out:
 *   1. a random v4, which makes every re-scan a different document, so
 *      "unchanged tree" and "changed tree" look identical downstream;
 *   2. a constant, which makes a changed tree look unchanged.
 *
 * The value is a hash of the document body, so it must move exactly when the
 * document moves - including the timestamp, because the timestamp is part of
 * the document even when it is not part of the inventory.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Ajv = require('ajv');
const addFormats = require('ajv-formats');

const FIXTURES = path.join(__dirname, 'fixtures');
const ENUM = new Set(
  JSON.parse(fs.readFileSync(path.join(FIXTURES, 'cryptography-defs.schema.json'), 'utf8'))
    .definitions.algorithmFamiliesEnum.enum
);
const SCAN = path.join(__dirname, '..', 'cbom-scan.cjs');
const SOURCE = path.join(FIXTURES, 'mlkem-control');
const UUID_RE = /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EPOCH = '1763251200'; // 2026-11-16T00:00:00Z, same pin as gen-sample

function copyTree(src) {
  const dest = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-serial-'));
  fs.cpSync(src, dest, { recursive: true });
  return dest;
}

function scan(dir, epoch = EPOCH, spec = null) {
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-out-')), 'bom.json');
  const args = [SCAN, '--dir', dir, '--out', out];
  if (spec) args.push('--spec', spec);
  const env = { ...process.env };
  if (epoch) env.SOURCE_DATE_EPOCH = epoch;
  else delete env.SOURCE_DATE_EPOCH;
  const res = spawnSync(process.execPath, args, {
    encoding: 'utf8',
    env,
  });
  assert.equal(res.status, 0, 'scan should succeed, stderr=' + res.stderr);
  return JSON.parse(fs.readFileSync(out, 'utf8'));
}

function validator17() {
  const ajv = new Ajv({ strict: false, allErrors: true, logger: false });
  addFormats(ajv);
  for (const f of ['spdx.schema.json', 'jsf-0.82.schema.json', 'cryptography-defs.schema.json']) {
    const p = path.join(FIXTURES, f);
    if (!fs.existsSync(p)) continue;
    const schema = JSON.parse(fs.readFileSync(p, 'utf8'));
    schema.$id = schema.$id || 'http://cyclonedx.org/schema/' + f;
    ajv.addSchema(schema, schema.$id);
  }
  const bom = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'bom-1.7.schema.json'), 'utf8'));
  bom.$id = bom.$id || 'http://cyclonedx.org/schema/bom-1.7.schema.json';
  return ajv.compile(bom);
}

describe('cbom-tools: serialNumber', () => {
  it('is a urn:uuid', () => {
    const bom = scan(SOURCE);
    assert.match(bom.serialNumber, UUID_RE);
  });

  it('carries a custom (version 8) nibble, because the value is derived, not random', () => {
    const bom = scan(SOURCE);
    const version = bom.serialNumber.split('-')[2][0];
    assert.equal(version, '8', 'a v4 nibble would claim randomness the value does not have');
    const variant = bom.serialNumber.split('-')[3][0];
    assert.ok(['8', '9', 'a', 'b'].includes(variant), 'variant nibble must be RFC 4122 10xx');
  });

  it('is identical across two scans of an unchanged tree at the same SOURCE_DATE_EPOCH', () => {
    const a = scan(SOURCE);
    const b = scan(SOURCE);
    assert.equal(a.serialNumber, b.serialNumber, 're-running must not mint a new identity');
    assert.deepEqual(a.components, b.components);
  });

  it('changes when the tree changes', () => {
    const base = scan(SOURCE);
    const dir = copyTree(SOURCE);
    fs.writeFileSync(
      path.join(dir, 'added-md5.js'),
      "const c = require('crypto');\nc.createHash('md5').update('x').digest('hex');\n",
      'utf8'
    );
    const after = scan(dir);
    assert.notEqual(after.serialNumber, base.serialNumber, 'a changed inventory must not keep the old identity');
    assert.notDeepEqual(after.components, base.components, 'the change must actually be visible in components');
  });

  it('is stable per content, not per output path', () => {
    const a = scan(SOURCE);
    const b = scan(SOURCE, EPOCH);
    assert.equal(a.serialNumber, b.serialNumber);
  });

  it('does not move when only the timestamp moves (the inventory is what it names)', () => {
    const a = scan(SOURCE, EPOCH);
    const b = scan(SOURCE, '1763251201');
    assert.notEqual(a.metadata.timestamp, b.metadata.timestamp, 'the two documents really differ');
    assert.equal(a.serialNumber, b.serialNumber, 'an unchanged tree must keep its identity');
  });

  it('is identical across two ordinary runs with no SOURCE_DATE_EPOCH at all', () => {
    const a = scan(SOURCE, null);
    const b = scan(SOURCE, null);
    assert.equal(a.serialNumber, b.serialNumber, 'CI must be able to compare two plain scans');
  });

  it('survives a spec-version change, because the inventory did not change', () => {
    const a = scan(SOURCE, EPOCH, '1.7');
    const b = scan(SOURCE, EPOCH, '1.6');
    assert.equal(a.serialNumber, b.serialNumber, 'a converter must not mint a new identity');

    const family = (doc) => {
      const ap = doc.components.map((c) => c.cryptoProperties && c.cryptoProperties.algorithmProperties);
      return ap.filter((x) => x && 'algorithmFamily' in x);
    };
    assert(family(a).length > 0, '1.7 carries the family');
    assert.equal(family(b).length, 0, '1.6 cannot express it, so it must not appear');
    const fams = family(a).map((x) => x.algorithmFamily);
    assert.ok(fams.includes('ML-KEM'), 'ML-KEM must map to its own family, not to a primitive name');
    assert.ok(fams.every((f) => ENUM.has(f)), 'every emitted family must be a member of the 1.7 enum');
  });

  it('validates against the 1.7 schema', () => {
    const bom = scan(SOURCE);
    const validate = validator17();
    const ok = validate(bom);
    if (!ok) {
      const msg = (validate.errors || [])
        .map((e) => `${e.instancePath || '/'}: ${e.message}`)
        .join('\n');
      assert.fail('CBOM with serialNumber failed 1.7 schema validation:\n' + msg);
    }
  });
});
