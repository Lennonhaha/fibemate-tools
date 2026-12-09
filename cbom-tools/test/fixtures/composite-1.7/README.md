# Composite representation fixtures — CycloneDX 1.7

Five CBOM documents that differ **only** in how a hybrid key exchange is represented.
They exist to make one question falsifiable:

> Does 1.7 have a first-class way to say "these two algorithms are one logical unit"?

All five validate against the vendored `bom-1.7.schema.json`. The fifth does **not**
pass the semantic layer in `validate-cbom.cjs`. That gap — schema green, meaning red —
is the reason the semantic layer exists.

| File | Shape | Schema | Semantics | What it shows |
|---|---|---|---|---|
| `1.7-a-family-only.json` | one algorithm, `algorithmFamily` only | VALID | OK | the minimum a scanner can emit; no grouping at all |
| `1.7-b-group-relation.json` | protocol asset + `relatedCryptographicAssets` → 2 algorithms | VALID | OK | the only *group-level* link 1.7 offers today |
| `1.7-c-cipher-suites.json` | `protocolProperties.cipherSuites[].algorithms` → 2 refs | VALID | OK | suite-level grouping, but the suite is not an algorithm |
| `1.7-d-two-components-property.json` | two components + a vendor `properties` string | VALID | OK | today's common workaround: the link is a string, not a reference |
| `1.7-e-negative-dangling-hybrid.json` | hybrid-named suite + one dangling ref | **VALID** | **2 errors** | the schema cannot tell you this document is incoherent |

## Why `1.7-e` matters

`1.7-e` names a suite `TLS_HYBRID_MLKEM768_AES_256_GCM_SHA384` and points it at one
real algorithm plus one reference that no component defines. The vendored schema
accepts it. A consumer that only runs schema validation ships this as evidence.

`validate-cbom.cjs` rejects it on two counts:

```
ref.dangling      reference "crypto:x25519-typo" does not resolve to any component
suite.hybrid-family  suite "...HYBRID..." does not reference two distinct algorithm families
```

That is the concrete argument for a first-class composite (or for a required
closed-reference rule), and it is why the fixtures are committed rather than
described.

## Running

```
node validate-cbom.cjs test/fixtures/composite-1.7/1.7-b-group-relation.json
node --test test/composite-fixtures.test.cjs
```

Exit codes: `0` schema valid and no semantic errors, `1` either layer failed,
`2` usage or IO error.

## Scope

These fixtures prove the *representation* question. They do not prove that any
implementation emits them, nor that CycloneDX 2.0 will adopt a composite shape.
