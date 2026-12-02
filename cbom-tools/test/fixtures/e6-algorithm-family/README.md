# E6 fixture: stateful hash-based signatures

The source file contains two identifiers the scanner already recognises:

- `lms_sha256_m32_h5`
- `xmss_sha256_10_256`

Before E6, both produced components with no `algorithmProperties`, because
`algo-metadata.json` had no entries for `LMS` or `XMSS`. The 1.7 document now
carries:

```json
"algorithmProperties": {
  "primitive": "signature",
  "algorithmFamily": "LMS"
}
```

`cbom-1.7.json` and `cbom-1.6.json` are scanner output kept as review fixtures.
`cbom-1.7.xml` is the same two components in CycloneDX 1.7 XML; it validates
against `bom-1.7.SNAPSHOT.xsd` from `cyclonedx-python-lib` 11.12.0. The XML is a
hand-written projection because `cbom-scan` only emits JSON; it exists so a
downstream XML consumer can exercise `algorithmFamily` without inventing one.

Regenerate the JSON:

```bash
node cbom-scan.cjs --dir test/fixtures/e6-algorithm-family --spec 1.7 \
  --out test/fixtures/e6-algorithm-family/cbom-1.7.json
node cbom-scan.cjs --dir test/fixtures/e6-algorithm-family --spec 1.6 \
  --out test/fixtures/e6-algorithm-family/cbom-1.6.json
```
