// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
'use strict';

/**
 * E6: the scanner already recognised LMS/XMSS identifiers but had no
 * algorithm metadata for them, so those components shipped without
 * cryptoProperties. These cases pin the three properties that matter:
 *
 *   1. the component exists and names the family in 1.7,
 *   2. the family is a member of the 1.7 enum, and the document validates,
 *   3. 1.6 drops the field rather than emitting an invalid document.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const Ajv = require('ajv');
const addFormats = require('ajv-formats');

const FIXTURES = path.join(__dirname, 'fixtures');
const SCAN = path.join(__dirname, '..', 'cbom-scan.cjs');
const FIXTURE = path.join(FIXTURES, 'e6-algorithm-family');
const ENUM = new Set(
  JSON.parse(fs.readFileSync(path.join(FIXTURES, 'cryptography-defs.schema.json'), 'utf8'))
    .definitions.algorithmFamiliesEnum.enum
);

function validatorFor(version) {
  const ajv = new Ajv({ strict: false, allErrors: true, logger: false });
  addFormats(ajv);
  for (const f of ['spdx.schema.json', 'jsf-0.82.schema.json', 'cryptography-defs.schema.json']) {
    const p = path.join(FIXTURES, f);
    if (!fs.existsSync(p)) continue;
    const schema = JSON.parse(fs.readFileSync(p, 'utf8'));
    schema.$id = schema.$id || 'http://cyclonedx.org/schema/' + f;
    ajv.addSchema(schema, schema.$id);
  }
  const bom = JSON.parse(fs.readFileSync(path.join(FIXTURES, `bom-${version}.schema.json`), 'utf8'));
  bom.$id = bom.$id || `http://cyclonedx.org/schema/bom-${version}.schema.json`;
  return ajv.compile(bom);
}

function scan(spec) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-e6-'));
  const out = path.join(dir, 'bom.json');
  const res = spawnSync(process.execPath, [SCAN, '--dir', FIXTURE, '--spec', spec, '--out', out], {
    encoding: 'utf8',
  });
  assert.equal(res.status, 0, 'scan failed: ' + res.stderr);
  const bom = JSON.parse(fs.readFileSync(out, 'utf8'));
  const validate = validatorFor(spec);
  assert.ok(validate(bom), `CycloneDX ${spec} schema: ` + JSON.stringify(validate.errors));
  return bom;
}

describe('E6 algorithmFamily for stateful hash-based signatures', () => {
  it('emits LMS and XMSS with a legal family in 1.7', () => {
    const bom = scan('1.7');
    const names = bom.components.map((c) => c.name).sort();
    assert.deepEqual(names, ['LMS', 'XMSS']);
    for (const comp of bom.components) {
      const ap = comp.cryptoProperties && comp.cryptoProperties.algorithmProperties;
      assert.ok(ap, comp.name + ' must carry algorithmProperties');
      assert.equal(ap.algorithmFamily, comp.name);
      assert.ok(ENUM.has(ap.algorithmFamily), ap.algorithmFamily + ' must be in the 1.7 enum');
    }
  });

  it('drops algorithmFamily in 1.6', () => {
    const bom = scan('1.6');
    assert.equal(bom.components.length, 2);
    for (const comp of bom.components) {
      const ap = comp.cryptoProperties && comp.cryptoProperties.algorithmProperties;
      assert.ok(ap, comp.name + ' must still carry primitive');
      assert.equal('algorithmFamily' in ap, false);
    }
  });
});
