// SPDX-License-Identifier: Apache-2.0
'use strict';

/**
 * Locks the five composite-representation fixtures and the semantic layer.
 *
 * The interesting case is 1.7-e: it is *schema-valid* and still wrong.
 * If a future schema update makes it invalid, or a future validator stops
 * rejecting it, the argument in the CycloneDX thread stops holding — so both
 * directions are asserted here rather than left to a manual run.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('child_process');
const path = require('path');
const fs = require('fs');

const ROOT = path.join(__dirname, '..');
const VALIDATOR = path.join(ROOT, 'validate-cbom.cjs');
const FIXTURES = path.join(__dirname, 'fixtures', 'composite-1.7');

function run(name) {
  const file = path.join(FIXTURES, name);
  assert.ok(fs.existsSync(file), `missing fixture: ${name}`);
  try {
    const out = execFileSync(process.execPath, [VALIDATOR, file, '--json'], { encoding: 'utf8' });
    return { code: 0, result: JSON.parse(out) };
  } catch (e) {
    assert.equal(e.status, 1, `validator crashed on ${name}: ${e.message}`);
    return { code: 1, result: JSON.parse(e.stdout) };
  }
}

describe('CycloneDX 1.7 composite fixtures', () => {
  for (const name of [
    '1.7-a-family-only.json',
    '1.7-b-group-relation.json',
    '1.7-c-cipher-suites.json',
    '1.7-d-two-components-property.json',
  ]) {
    it(`${name} is schema-valid and semantically clean`, () => {
      const { code, result } = run(name);
      assert.equal(result.schemaValid, true, `${name}: ${JSON.stringify(result.schemaErrors)}`);
      assert.deepEqual(result.errors, []);
      assert.equal(code, 0);
    });
  }

  it('1.7-a is the only shape with no group linkage', () => {
    const { result } = run('1.7-a-family-only.json');
    assert.equal(result.infos.length, 1);
    assert.match(result.infos[0], /group\.linkage-absent/);
  });

  it('1.7-b links two algorithms to one logical unit (the 1.7 workaround)', () => {
    const { result } = run('1.7-b-group-relation.json');
    assert.equal(result.infos.length, 0, 'group linkage should suppress the absent-linkage note');
  });

  it('1.7-e is schema-valid but semantically rejected', () => {
    const { code, result } = run('1.7-e-negative-dangling-hybrid.json');
    assert.equal(result.schemaValid, true, 'the point of this fixture is that the schema alone accepts it');
    assert.equal(code, 1);
    const joined = result.errors.join('\n');
    assert.match(joined, /ref\.dangling/);
    assert.match(joined, /suite\.hybrid-family/);
  });
});
