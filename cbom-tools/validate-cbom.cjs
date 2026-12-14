#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

/**
 * Standalone CycloneDX 1.7 CBOM validator: schema first, semantics second.
 *
 * Why this exists: the official schema can validate a document that is
 * semantically incoherent — a "hybrid" cipher suite pointing at one algorithm,
 * or at a bom-ref that no component defines. Schema validation answers
 * "is this shaped like a CBOM"; it cannot answer "does this document mean
 * anything". The second question is the one that matters when the document is
 * used as evidence.
 *
 * Exit codes: 0 = schema valid and no semantic errors (warnings allowed)
 *             1 = schema invalid, or semantic errors
 *             2 = usage / IO error
 *
 * Deliberately does NOT shell out to the CycloneDX CLI: a validator that
 * depends on the tool under discussion cannot be used as independent evidence.
 */

const fs = require('fs');
const path = require('path');
const Ajv = require('ajv');
const addFormats = require('ajv-formats');

const FIXTURES = path.join(__dirname, 'test', 'fixtures');
const SCHEMA = path.join(FIXTURES, 'bom-1.7.schema.json');

function loadValidator() {
  const schema = JSON.parse(fs.readFileSync(SCHEMA, 'utf8'));
  const ajv = new Ajv({ strict: false, allErrors: true, logger: false });
  addFormats(ajv);
  // The vendored schema uses two JSON-Schema-draft-2019 formats that
  // ajv-formats does not implement. Registering them as no-ops keeps the
  // output free of "unknown format" noise; they are not load-bearing here.
  ajv.addFormat('iri-reference', true);
  ajv.addFormat('idn-email', true);
  ajv.addSchema(JSON.parse(fs.readFileSync(path.join(FIXTURES, 'spdx.schema.json'), 'utf8')), 'spdx.schema.json');
  ajv.addSchema(JSON.parse(fs.readFileSync(path.join(FIXTURES, 'cryptography-defs.schema.json'), 'utf8')), 'cryptography-defs.schema.json');
  ajv.addSchema(JSON.parse(fs.readFileSync(path.join(FIXTURES, 'jsf-0.82.schema.json'), 'utf8')), 'jsf-0.82.schema.json#/definitions/signature');
  return ajv.compile(schema);
}

const HYBRID_NAME = /hybrid/i;

function checkSemantics(bom) {
  const errors = [];
  const warnings = [];
  const infos = [];

  const add = (list, code, msg, where) => list.push(where ? `${code} @ ${where}: ${msg}` : `${code}: ${msg}`);

  const components = Array.isArray(bom.components) ? bom.components : [];
  if (components.length === 0) add(errors, 'bom.no-components', 'document declares no components');

  const byRef = new Map();
  for (const c of components) {
    const ref = c['bom-ref'];
    if (!ref) {
      add(errors, 'component.missing-bom-ref', `component "${c.name || '(unnamed)'}" has no bom-ref`);
      continue;
    }
    if (byRef.has(ref)) add(errors, 'component.duplicate-bom-ref', `bom-ref "${ref}" is declared more than once`);
    byRef.set(ref, c);
  }

  const resolve = (ref, where) => {
    if (!byRef.has(ref)) {
      add(errors, 'ref.dangling', `reference "${ref}" does not resolve to any component`, where);
      return null;
    }
    return byRef.get(ref);
  };

  let sawGroupLinkage = false;

  for (const c of components) {
    const cp = c.cryptoProperties;
    if (c.type === 'cryptographic-asset' && (!cp || !cp.assetType)) {
      add(errors, 'component.missing-assetType', `cryptographic-asset "${c['bom-ref']}" has no cryptoProperties.assetType`, c['bom-ref']);
      continue;
    }
    if (!cp) continue;

    if (cp.assetType === 'algorithm' && cp.algorithmProperties && !cp.algorithmProperties.primitive) {
      add(warnings, 'algorithm.missing-primitive', 'algorithm asset has no primitive', c['bom-ref']);
    }

    const pp = cp.protocolProperties;
    if (!pp) continue;

    if (!pp.type) add(errors, 'protocol.missing-type', 'protocol asset has no protocolProperties.type', c['bom-ref']);

    const related = Array.isArray(pp.relatedCryptographicAssets) ? pp.relatedCryptographicAssets : [];
    if (related.length > 0) sawGroupLinkage = true;
    for (const r of related) {
      if (r && r.ref) resolve(r.ref, `${c['bom-ref']}.relatedCryptographicAssets`);
    }

    const suites = Array.isArray(pp.cipherSuites) ? pp.cipherSuites : [];
    for (const [i, suite] of suites.entries()) {
      const where = `${c['bom-ref']}.cipherSuites[${i}]`;
      const refs = Array.isArray(suite.algorithms) ? suite.algorithms : [];
      const resolved = refs.map((r) => resolve(r, where)).filter(Boolean);
      if (refs.length === 0) add(warnings, 'suite.no-algorithms', 'cipher suite declares no algorithms', where);

      if (HYBRID_NAME.test(suite.name || '') || HYBRID_NAME.test(suite.identifiers ? suite.identifiers.join(' ') : '')) {
        if (new Set(refs).size < 2) {
          add(errors, 'suite.hybrid-arity', `suite "${suite.name}" is named hybrid but references ${new Set(refs).size} distinct algorithm(s)`, where);
        }
        const families = new Set(
          resolved
            .map((r) => (r.cryptoProperties && r.cryptoProperties.algorithmProperties && r.cryptoProperties.algorithmProperties.algorithmFamily) || null)
            .filter(Boolean)
        );
        if (families.size < 2) {
          add(errors, 'suite.hybrid-family', `suite "${suite.name}" does not reference two distinct algorithm families`, where);
        }
      }
    }
  }

  if (!sawGroupLinkage) {
    infos.push('group.linkage-absent: no component links two algorithms as one logical unit (1.7 has no first-class composite)');
  }

  return { errors, warnings, infos };
}

function main(argv) {
  const file = argv[2];
  if (!file) {
    console.error('usage: node validate-cbom.cjs <bom.json> [--json]');
    return 2;
  }
  let bom;
  try {
    bom = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    console.error('cannot read/parse ' + file + ': ' + e.message);
    return 2;
  }

  const validate = loadValidator();
  const schemaOk = validate(bom);
  const schemaErrors = schemaOk ? [] : validate.errors.map((e) => `${e.instancePath || '/'} ${e.message}`);

  const { errors, warnings, infos } = checkSemantics(bom);
  const result = { file, specVersion: bom.specVersion, schemaValid: schemaOk, schemaErrors, ...{ errors, warnings, infos } };

  if (argv.includes('--json')) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`file        ${path.basename(file)}`);
    console.log(`specVersion ${bom.specVersion}`);
    console.log(`schema      ${schemaOk ? 'VALID' : 'INVALID (' + schemaErrors.length + ')'}`);
    for (const e of schemaErrors.slice(0, 5)) console.log('  schema: ' + e);
    console.log(`semantics   ${errors.length === 0 ? 'OK' : errors.length + ' error(s)'}`);
    for (const e of errors) console.log('  error:   ' + e);
    for (const w of warnings) console.log('  warning: ' + w);
    for (const i of infos) console.log('  info:    ' + i);
  }

  return schemaOk && errors.length === 0 ? 0 : 1;
}

process.exit(main(process.argv));
