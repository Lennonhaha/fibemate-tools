# cbom-audit engine: extraction design

**Status:** design only. No code changes in this round.  
**Date:** 2026-12-14  
**Target:** `cbom-tools/validate-cbom.cjs`

## 1. Problem

`validate-cbom.cjs` currently does four jobs in one file:

1. loads the vendored CycloneDX schema and Ajv;
2. validates the document against the schema;
3. runs semantic rules inside `checkSemantics()`;
4. formats text/JSON and chooses the process exit code.

That is acceptable for one CLI, but it makes the semantic layer hard to reuse
from the scanner, the differ, or a future `cbom-audit` command. A second caller
would either copy `checkSemantics()` or import the CLI and inherit its output
and exit behaviour.

## 2. Goals and non-goals

### Goals

- Separate schema validation from semantic rules from report rendering.
- Keep the existing CLI output, JSON field names, rule IDs, and exit codes.
- Make the semantic engine callable without a process exit or console output.
- Allow rules to be added and tested one at a time.

### Non-goals

- No new semantic claims in this extraction.
- No change to the vendored schemas or the CycloneDX spec version.
- No network access, no shelling out to the CycloneDX CLI.
- No rewrite of `cbom-scan.cjs`, `cbom-diff.js`, or `cbom-compliance.cjs` in
  this phase.

## 3. Boundaries

### 3.1 Schema layer

Proposed module: `cbom-tools/lib/schema-validator.cjs`

```js
createSchemaValidator({ schemaPath, fixturesDir }) -> {
  validate(bom): { valid: boolean, errors: string[] }
}
```

Responsibilities:

- load and compile the vendored schema once;
- register the no-op formats and auxiliary schemas;
- return schema errors as strings;
- never run semantic rules, print, or exit.

The existing `loadValidator()` moves here almost unchanged.

### 3.2 Semantic engine

Proposed module: `cbom-tools/lib/semantic-engine.cjs`

```js
createSemanticEngine({ rules, policy }) -> {
  run(bom): {
    errors: string[],
    warnings: string[],
    infos: string[],
    diagnostics: Diagnostic[]
  }
}
```

Rule contract:

```js
{
  id: 'component.missing-bom-ref',
  severity: 'error' | 'warning' | 'info',
  appliesTo: 'document' | 'component' | 'protocol' | 'suite',
  evaluate(ctx, node): Diagnostic[]
}
```

`ctx` provides only the shared facts a rule needs:

```js
{
  bom,
  components,
  byRef,          // Map<bom-ref, component>
  resolve(ref),   // returns component or null; does not emit
  policy          // future policy profile; empty in phase 1
}
```

`Diagnostic` is structured first, rendered later:

```js
{
  code, severity, message, where,
  // optional: componentRef, ruleId
}
```

The engine must not print and must not call `process.exit()`.

### 3.3 Report layer

Proposed module: `cbom-tools/lib/cbom-report.cjs`

```js
formatJson(result) -> string
formatText(result) -> string
exitCode(result) -> 0 | 1 | 2
```

It owns the existing text layout:

```text
file        ...
specVersion ...
schema      VALID / INVALID (n)
semantics   OK / n error(s)
  error:   ...
  warning: ...
  info:    ...
```

and the existing JSON shape:

```js
{
  file,
  specVersion,
  schemaValid,
  schemaErrors,
  errors,
  warnings,
  infos
}
```

The phase-1 implementation may keep `diagnostics` out of the public JSON to
avoid changing downstream consumers; the engine can return it internally.

### 3.4 CLI adapter

`validate-cbom.cjs` becomes a thin composition root:

```js
const schema = createSchemaValidator({ ... });
const engine = createSemanticEngine({ rules: structuralRules, policy: {} });

const schemaResult = schema.validate(bom);
const semanticResult = engine.run(bom);
const result = merge({ file, specVersion, ...schemaResult, ...semanticResult });
console.log(json ? formatJson(result) : formatText(result));
process.exit(exitCode(result));
```

No rule logic remains in the CLI after the migration is complete.

## 4. Rule migration order

### Phase 1: structural rules (move first)

These rules are mostly independent of policy and cryptographic interpretation:

| Rule ID | Current location | Why first |
|---|---|---|
| `bom.no-components` | `checkSemantics` | Document-level invariant |
| `component.missing-bom-ref` | `checkSemantics` | Reference map prerequisite |
| `component.duplicate-bom-ref` | `checkSemantics` | Reference map prerequisite |
| `ref.dangling` | `checkSemantics` resolver | Shared by several rules |
| `component.missing-assetType` | `checkSemantics` | Structural asset check |
| `protocol.missing-type` | `checkSemantics` | Structural protocol check |

They also give the engine a real resolver test surface before policy rules move.

### Phase 1: keep in `validate-cbom.cjs`

| Rule ID | Reason to keep temporarily |
|---|---|
| `algorithm.missing-primitive` | Warning-only; policy may later decide severity |
| `suite.no-algorithms` | Cipher-suite specific |
| `suite.hybrid-arity` | Hybrid policy; depends on distinct-ref counting |
| `suite.hybrid-family` | Hybrid policy; depends on `algorithmFamily` semantics |
| `group.linkage-absent` | Informational observation, not an error |

These remain in the CLI as a `legacySemantics()` block. The adapter merges their
diagnostics with the engine output. They move only after the engine supports
policy profiles and the hybrid fixtures are parameterised.

### Phase 2: policy rules

Move the hybrid and group rules once:

- the engine has a `policy` object (for example `{ hybrid: 'strict' }`);
- the existing fixtures `composite-1.7`, `e6-algorithm-family`, and
  `omission-semantics` run through both paths with identical diagnostics;
- the report layer can preserve warning/info ordering.

## 5. Compatibility contract

The extraction must preserve all of the following:

1. Exit codes: `0` schema valid and no semantic errors; `1` schema invalid or
   semantic errors; `2` usage/IO.
2. Rule IDs and the `code @ where: message` string shape.
3. JSON field names and ordering of `errors` / `warnings` / `infos`, including
   array element order (not just set membership).
4. Text output labels (`file`, `specVersion`, `schema`, `semantics`).
5. No stdout/stderr output from the engine or schema module.

A change to any of these is a separate, reviewed change, not part of the
extraction.

## 6. Test plan

1. **Characterisation first:** run the current CLI with `--json` over this exact
   set and record the output before moving code:
   - `test/fixtures/composite-1.7/1.7-a-family-only.json` through
     `1.7-f-sm2mlkem768-4590.json` (6 files; `1.7-e` is the schema-valid
     semantic-negative case);
   - `test/fixtures/e6-algorithm-family/cbom-1.6.json` and
     `cbom-1.7.json` (2 files; the XML file and `fixture.c` are not validator
     inputs);
   - the two BOM shapes generated by `test/omission-semantics.test.cjs`
     (omitted vs explicit `0`); there is no static `omission-semantics` fixture
     directory.

   This list is the definition of "every fixture" for the engine extraction.
   Other `test/fixtures/**` JSON used by scanner tests is out of scope unless it
   is added to this list explicitly.
2. **Dual-run:** add `--engine=next` to route through the new engine while the
   legacy path remains; assert byte-for-byte JSON equality on all fixtures,
   including array order. Do not compare a sorted or set-normalised form.
3. **Negative control:** feed a fixture with a dangling `bom-ref` and assert the
   engine emits `ref.dangling` with the same `where`; feed a clean fixture and
   assert no diagnostic. For `group.linkage-absent`, compare the whole `infos`
   array as ordered data: `1.7-a` has exactly one such info, `1.7-b` has zero,
   and the adapter must append the legacy info after engine diagnostics without
   sorting. Add a deliberate reorder control so a sorted comparator fails.
4. **Exit-code test:** run the CLI on valid, schema-invalid, and semantic-invalid
   inputs; assert `0/1/1` and `2` for a missing file.
5. **No side effects:** import the engine directly and assert it returns data
   without writing to stdout/stderr; capture both streams and assert empty.

## 7. Open decisions

- Whether `diagnostics` becomes part of the public JSON in a later minor
  release; phase 1 keeps it internal.
- Whether rule severity becomes policy-configurable or stays hard-coded per
  rule. The safe default is hard-coded until a caller needs otherwise.
- Whether `cbom-audit` is a new subcommand of `cbom-tools` or a thin wrapper
  over the engine. That decision belongs after the extraction, not in it.

## 8. Acceptance for this design

This document is complete when the boundaries above are agreed; no code is
changed until the characterisation tests in §6 exist. The first code change
should be the schema module plus the structural rules, with the CLI still
producing identical output.
