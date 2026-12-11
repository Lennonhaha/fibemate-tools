# Composite representation fixtures — CycloneDX 1.7

Six CBOM documents that differ **only** in how a hybrid key exchange is represented.
They exist to make one question falsifiable:

> Does 1.7 have a first-class way to say "these two algorithms are one logical unit"?

All six validate against the vendored `bom-1.7.schema.json`. `1.7-e` does **not**
pass the semantic layer in `validate-cbom.cjs`. That gap — schema green, meaning red —
is the reason the semantic layer exists.

| File | Shape | Schema | Semantics | What it shows |
|---|---|---|---|---|
| `1.7-a-family-only.json` | one algorithm, `algorithmFamily` only | VALID | OK | the minimum a scanner can emit; no grouping at all |
| `1.7-b-group-relation.json` | protocol asset + `relatedCryptographicAssets` → 2 algorithms | VALID | OK | the only *group-level* link 1.7 offers today |
| `1.7-c-cipher-suites.json` | `protocolProperties.cipherSuites[].algorithms` → 2 refs | VALID | OK | suite-level grouping, but the suite is not an algorithm |
| `1.7-d-two-components-property.json` | two components + a vendor `properties` string | VALID | OK | today's common workaround: the link is a string, not a reference |
| `1.7-e-negative-dangling-hybrid.json` | hybrid-named suite + one dangling ref | **VALID** | **2 errors** | the schema cannot tell you this document is incoherent |
| `1.7-f-sm2mlkem768-4590.json` | suite referenced by IANA group `4590`, two independent algorithm assets | VALID | OK | a wire-observed group id resolves to `crypto:sm2` + `crypto:ml-kem-768` |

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

## Why `1.7-f` matters

`1.7-f` starts from the identifier a consumer actually sees on the wire: TLS
group `4590` (`curveSM2MLKEM768`, IANA TLS Supported Groups, assigned to
`draft-yang-tls-hybrid-sm2-mlkem`). The protocol component lists both the IANA
code point and the registered name in `cipherSuites[].tlsGroups`
(`["curveSM2MLKEM768", "4590"]`), and points the suite at two independently
described algorithm assets with **different `algorithmFamily` values** (`SM2`,
`ML-KEM`). No vendor property is involved: the join key is a standard field.

`test/composite-fixtures.test.cjs` resolves it the way a consumer would: select the
protocol component by `4590`, read `cipherSuites[].algorithms`, and resolve every
`bom-ref`. The assertion requires exactly `crypto:sm2` + `crypto:ml-kem-768`, with
primitives `key-agree` + `kem` and two distinct families. A negative control
(`4591`) must match nothing, so the test can fail.

One thing this fixture cannot do: `protocolProperties` has
`additionalProperties: false` and no key-exchange slot in 1.7. The IANA code
point can only travel as a free-form `tlsGroups` string; there is no
schema-sanctioned `protocolProperties.keyExchange`. That absence is part of the
representation gap this directory documents, and it is the difference between
this 1.7 compatibility shape and the 2.0 `composition` slot in #1213.

## Running

```
node validate-cbom.cjs test/fixtures/composite-1.7/1.7-b-group-relation.json
node validate-cbom.cjs test/fixtures/composite-1.7/1.7-f-sm2mlkem768-4590.json
node --test test/composite-fixtures.test.cjs
```

Exit codes: `0` schema valid and no semantic errors, `1` either layer failed,
`2` usage or IO error.

## Scope

These fixtures prove the *representation* question. They do not prove that any
implementation emits them, nor that CycloneDX 2.0 will adopt a composite shape.
