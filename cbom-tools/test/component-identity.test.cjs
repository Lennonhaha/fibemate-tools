#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

/**
 * E2 of the CBOM minimum-elements work: `metadata.component`.
 *
 * A CBOM without a subject is an inventory with no owner. Every procurement
 * review starts by asking "whose product is this a bill of materials for";
 * until 0.3.3 the answer was nowhere in the document.
 *
 * The rule these tests lock down is that the subject is either declared by
 * the operator or absent - never guessed. A directory basename looks like a
 * free win until the scan runs from a CI checkout called `workspace-7f3a`.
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
const SCAN = path.join(__dirname, '..', 'cbom-scan.cjs');
const SUBJECT_DIR = path.join(FIXTURES, 'mlkem-control');

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-identity-'));
}

function scan(args) {
  return spawnSync(process.execPath, [SCAN, ...args], { encoding: 'utf8' });
}

function scanOk(extraArgs) {
  const out = path.join(tmpDir(), 'bom.json');
  const res = scan(['--dir', SUBJECT_DIR, '--out', out, ...extraArgs]);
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

describe('cbom-tools: BOM subject (metadata.component)', () => {
  it('omits the subject when no identity flag is given', () => {
    const bom = scanOk([]);
    assert.equal(bom.metadata.component, undefined, 'an undeclared subject must not be invented');
    assert.ok(bom.metadata.timestamp, 'timestamp must still be present');
  });

  it('writes name and defaults the type to application', () => {
    const bom = scanOk(['--component-name', 'acme-gateway']);
    assert.deepEqual(bom.metadata.component, { type: 'application', name: 'acme-gateway' });
  });

  it('writes type, version and supplier when all are given', () => {
    const bom = scanOk([
      '--component-name', 'acme-gateway',
      '--component-version', '2.4.1',
      '--component-type', 'container',
      '--supplier', 'ACME Ltd',
    ]);
    assert.deepEqual(bom.metadata.component, {
      type: 'container',
      name: 'acme-gateway',
      version: '2.4.1',
      supplier: { name: 'ACME Ltd' },
    });
  });

  it('accepts the --flag=value form too', () => {
    const bom = scanOk(['--component-name=acme-gateway', '--component-version=1.0.0']);
    assert.equal(bom.metadata.component.name, 'acme-gateway');
    assert.equal(bom.metadata.component.version, '1.0.0');
  });

  it('still validates against the 1.7 schema once a subject is present', () => {
    const bom = scanOk([
      '--component-name', 'acme-gateway',
      '--component-version', '2.4.1',
      '--supplier', 'ACME Ltd',
    ]);
    const validate = validator17();
    const ok = validate(bom);
    if (!ok) {
      const msg = (validate.errors || [])
        .map((e) => `${e.instancePath || '/'}: ${e.message}`)
        .join('\n');
      assert.fail('subject-bearing CBOM failed 1.7 schema validation:\n' + msg);
    }
  });

  it('rejects a version without a subject (exit 2, not a silent drop)', () => {
    const res = scan(['--dir', SUBJECT_DIR, '--component-version', '1.0.0']);
    assert.equal(res.status, 2, 'a version with nothing to attach it to is a usage error');
    assert.match(res.stderr, /--component-name is required/);
  });

  it('rejects a supplier without a subject', () => {
    const res = scan(['--dir', SUBJECT_DIR, '--supplier', 'ACME Ltd']);
    assert.equal(res.status, 2);
    assert.match(res.stderr, /--component-name is required/);
  });

  it('rejects an empty --component-name instead of writing an empty name', () => {
    const res = scan(['--dir', SUBJECT_DIR, '--component-name=']);
    assert.equal(res.status, 2);
    assert.match(res.stderr, /--component-name needs a value/);
  });

  it('rejects an unknown --component-type and lists the accepted ones', () => {
    const res = scan(['--dir', SUBJECT_DIR, '--component-name', 'x', '--component-type', 'cryptographic-asset']);
    assert.equal(res.status, 2);
    assert.match(res.stderr, /--component-type must be one of/);
    assert.match(res.stderr, /application/);
  });
});
