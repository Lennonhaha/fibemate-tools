# cbom-tools

![coverage](https://img.shields.io/badge/coverage-96.5%25%20lines-brightgreen)
![gate](https://img.shields.io/badge/CI%20floor-90%25%20lines-blue)

**Cryptographic Bill of Materials — scan, diff, report.**

Scan a directory tree for cryptographic assets, emit a
[CycloneDX 1.7](https://cyclonedx.org/specification/overview/) CBOM, and diff two
CBOMs to detect algorithm additions, removals, and metadata changes.
1.6 output is still available with `--spec 1.6` for consumers that have not
moved yet.

Zero external dependencies. Pure Node.js.

Two properties make the output usable in a 密评 review rather than only as an
inventory: every verdict points at a file and a line you can open, and the report
refuses to produce a score (see [Compliance view](#3-compliance-view-密评-self-check-report)).

## What it scans

Files: `.js .mjs .cjs .ts .tsx .jsx`, `.c .cc .cpp .cxx .h .hh .hpp`, `.py`,
`.java`, `.go`, `.kt .kts`, `.cs`, `.rs`, `.swift`, `.rb`, `.php`, plus data
files `.yaml .yml .json .toml`.

Where the algorithm is an argument rather than a word, the call site is read:

| file | form | reported as |
| --- | --- | --- |
| JS / TS | `c.createCipheriv('aes-256-cbc', key, iv)` | AES-CBC |
| Java | `Cipher.getInstance("AES/CBC/PKCS5Padding")` | AES-CBC |
| Go | `aes.NewCipher(key)` + `cipher.NewCBCEncrypter(block, iv)` | AES-CBC |
| Python | `AES.new(key, AES.MODE_CBC, iv)` (PyCryptodome) | AES-CBC |

Everywhere else the name is matched as written: `AES-CBC`, `SM4/CBC`, `sha-256`,
`chacha20-poly1305`, `RSA`, `MD5`. The mode decides the component name, so
`AES/CBC/PKCS5Padding` and `aes-256-cbc` both land on `AES-CBC` instead of
splitting into two entries nobody can diff.

Known limits, stated rather than papered over: a JCE transformation held in a
variable (`Cipher.getInstance(ALGO)`), a Go block cipher built in a different file
from its mode call, a PyCryptodome `algorithms.AES(...)` / `modes.CBC(...)` split
across two expressions, and any name assembled at runtime are not resolved.
Lockfiles are skipped on purpose — an integrity digest is a tarball hash, not a
use of SHA-512 — as are dependency manifests (read by the dependency pass, so
"depends on" cannot turn into "uses") and CycloneDX documents (a CBOM is not
source).

## What this tool does not do

Three things that are easy to misread:

- **It does not find vulnerabilities.** No CVE lookup, no taint analysis, no judgement about whether an algorithm choice is sound. It reports *where cryptographic APIs are called*, and says nothing about whether they are called well.
- **It does not guarantee a complete inventory.** Detection is pattern-based per language and library. A clean scan means "no match against the patterns this version knows" — not "there is no cryptography here". Generated code, native bindings, vendored binaries, and names computed at runtime (`process.env`, a network response, a value assembled from variables) can all be missed. The CBOM is evidence of what was found, not a certificate of what exists.

  Names assembled from *literals* are resolved before matching — `'sha' + '256'`, `['sh','a256'].join('')`, `` `ml-kem-${'768'}` ``, base64 payloads, `\x` escapes. `test/fixtures/evasion/` holds one fixture per form, so this claim is executable rather than aspirational. See [Testing](#testing).
- **It does not execute the code it scans.** Files are read and parsed. Nothing in the scanned tree is run.

A CBOM is an inventory to review. It is not a compliance conclusion, and it cannot replace an audit.

## Try it without installing

```
npx cbom-tools scan --dir ./my-project --out cbom.json --spec 1.7
npx cbom-tools diff cbom-before.json cbom-after.json
```

Global install (optional):

```
npm install -g cbom-tools
```

## Usage

### 1. Scan a project

```
npx cbom-tools scan --dir ./my-project --out cbom.json --spec 1.7
```

`cbom-scan` is still installed as a standalone alias.

### 1b. Observe hybrid PQC names in local configuration

```
npx cbom-tools observations ./my-project --json
```

This reader answers two narrow questions and nothing else: does a local
configuration file name a hybrid key-exchange group (`X25519MLKEM768`), and
does an SSH configuration name a hybrid key-exchange or host-key algorithm
(`mlkem768x25519-sha256`, `ssh-mldsa44-ed25519`)? Each answer is one of three
states:

| State | Means |
|---|---|
| `observed` | the token appears on a line that puts it in force, with file and line |
| `not-observed` | the token was not in the files read — **not** a statement that the algorithm is disabled |
| `unclear` | no configuration file was in scope, so the question was never asked |

Three deliberate refusals, all visible in the output: a commented line is not
evidence; a token behind `-` or `!` is reported as *excluded*, not as enabled;
and a token on a directive that does not carry it (a `Banner` line, say) is not
an answer.

**Scope limit.** This reads files on disk only. `sshd -T`, an OpenSSL provider
loaded at run time, and a platform default that no file mentions are all out of
scope, and there is a note in the output saying so. It reports names as found
and makes no judgement about the security of any named algorithm.

**These are reference observations, not findings.** They record whether a name is
present, not whether a policy was violated, so they carry no severity and cannot
fail a build. Promoting a rule from observation to finding is gated on a separate
false-positive evaluation first: a labelled baseline of configurations that are
known-compliant and known-non-compliant, with precision and recall reported per
rule. Without that measurement the rule stays an observation, however obvious it
looks — "this configuration is wrong" is a much stronger claim than "this token is
on this line", and only one of them has been measured here.

### 1c. Two more reference rows: named algorithms and named curves

The same reader also looks for names that carry external context, and prints that
context next to the hit rather than in a separate document:

- **Named NGCC candidates with public cryptanalysis.** A dependency manifest
  (`package.json`, `requirements.txt`, `Cargo.toml`, `go.mod`) or a source file
  that names `Origami` or `VDOO` produces a row citing the paper, the attack in
  one line, the authors' cost figure, and the paper's own boundary. The cost is
  labelled *authors, not reproduced* — this tool does not run the attack. Two
  entries ship in `data/ngcc-attack-index.json`: ePrint 2026/2390 (Origami,
  forgery from the public key alone) and ePrint 2026/2528 (VDOO, wedge estimate
  for the 512-bit set). An entry records that a public structural attack exists;
  it is not a verdict that the algorithm is broken in a given deployment.
- **Curve names with dated constraints.** `P-256` / `secp256r1` / `prime256v1`
  produces a row citing the constraints that name it, each with a date and a
  scope: Windows distrust of P-256 roots from 2027-02-23, Chrome/Edge/Apple
  rejection of P-256 CA chains from 2027-03-15, Cloudflare's own reissue target
  2027-01-15, CNSA 2.0
  acquisition rules for U.S. NSS from 2027-01-01, and NIST IR 8547 deprecation
  after 2030. `P-384` / `P-521` gets its own row and a note that a longer
  classical curve is not a post-quantum answer. The constraint list lives in
  `data/policy-constraints.json`.

Both rows are observations. Neither can fail a build, and neither says the tree
violates the cited rule — the reader cannot see the deployment, the certificate
chain, or the procurement context that the rule actually governs.

CBOM-level curve association (a scanned component whose `curve` is `P-256`) is a
separate view: `cbom-compliance` section 8 already maps recorded curves to the
same external statements and prints an evidence level per rule. The rows here
answer the narrower question "does this file name the curve", for trees that
have not been through `cbom-scan` yet.

### 1d. One file behind both views

`cbom-compliance` section 8 and the curve rows above read the same
`data/policy-constraints.json`. An entry carries the label each view prints
(`ids`), so the same dated fact is `CERT-TRUST-2027` in the report and
`chrome-p256-ca-2027` in the reader. Editing a date once moves both views; a
test compares each view's output against the file, so re-inlining a copy turns
red. The report now prints the effective date in its section 8 table as well.

`test/pack-tarball.test.cjs` packs the tarball, installs it into an empty
directory and asks the installed CLI all three states. That is what catches a
file the code reads at runtime but `package.json` `files` does not ship — the
0.2.1 failure mode, now enforced instead of remembered.

Two things travel with the answer rather than living in a document:

- Every `not-observed` row carries a hint, in the JSON and in the printed output:
  not found in the files read does not mean the algorithm is unused or disabled.
- The P-256 row says what the rule governs — CA signing keys, not leaf
  certificates — and keeps the roadmap split: 2027-03-15 is the reported
  browser deadline, while Mozilla's P-384 preference is a roadmap, not a
  deadline. The Chrome/Edge entry is labelled `official (operator blog)` on
  Cloudflare's 2026-12-11 post, which also records 2027-01-15 as Cloudflare's
  own reissue target and 2027-02-23 as the Windows trust-removal date.

The strings this section depends on are pinned by tests, not by review: deleting
`authors, not reproduced` from the render, editing the VDOO id back to another
paper, or dropping a `notConcluded` string each turns the suite red.

### Spec version

`--spec` accepts `1.7` (default) and `1.6`. Both forms work:
`--spec 1.7` and `--spec=1.7`. Anything else is a usage error (exit 2)
rather than a silent fallback — a BOM that claims a version it does not
conform to is worse than no BOM.

The schema is the contract, so CI validates the emitted document against the
official `bom-1.7.schema.json` (and, for `--spec 1.6`, against
`bom-1.6.schema.json`). The two differ in the declared version and in which
documented fields are permitted; the findings themselves are identical, and a
test asserts exactly that.

### BOM subject (`metadata.component`)

A CBOM says which algorithms are present. It does not say whose product they
are in, and that is the first question a procurement or assessment review
asks. Pass the subject explicitly:

```
npx cbom-tools scan --dir ./my-project --out cbom.json \
  --component-name acme-gateway \
  --component-version 2.4.1 \
  --component-type container \
  --supplier "ACME Ltd"
```

`--component-type` accepts `application` (default), `library`, `framework`,
`container`, `operating-system`, `device`, `firmware`, `platform`. Anything
else is a usage error rather than a silently ignored flag.

Supplying `--component-version`, `--component-type` or `--supplier` without
`--component-name` also exits 2: there is no subject to attach them to, and a
flag that is accepted but discarded is worse than one that is rejected.

**When no subject is declared, `metadata.component` is omitted rather than
guessed.** A directory basename looks like a free win until the scan runs from
a CI checkout called `workspace-7f3a`. An absent subject is visibly absent; an
invented one is silently wrong. `cbom-validate` reports the omission.


### BOM identity (`serialNumber`)

Every document carries `serialNumber: urn:uuid:...`, derived from the
inventory itself (the subject plus the components), not generated at random.

| change | serial moves? |
|---|---|
| re-scan an unchanged tree | no |
| add or remove a cryptographic asset | yes |
| change the declared subject | yes |
| re-emit the same findings as `--spec 1.6` | no |
| a new `timestamp` | no |

A random v4 would make "same BOM, re-run" indistinguishable from "the tree
changed", which is the one comparison a serial number is for here. The version
nibble is `8` (RFC 9562 custom) rather than `4`, because the value is derived
and claiming randomness would be a lie the format can express.

With `SOURCE_DATE_EPOCH` set the whole document is byte-identical across runs,
which is what lets CI assert that the committed sample still matches a fresh
scan.

### Algorithm family (`algorithmFamily`)

Where the family of an algorithm is known, the scanner emits the CycloneDX 1.7
`algorithmProperties.algorithmFamily` value from the 98-member enumeration in
`cryptography-defs.schema.json`: `ML-KEM`, `ML-DSA`, `SLH-DSA`, `SHA-2`, `AES`,
`ECDH`, `EdDSA` and so on.

49 of the 70 entries in `algo-metadata.json` map to an enumerable family. The
other 21 are **omitted, not approximated**: HQC, BIKE, Classic-McEliece,
FrodoKEM, NTRU, NTRU-Prime, Kyber, Falcon, Dilithium, MAYO, CROSS, UOV, SNOVA,
SQIsign, SDitH, MQOM and QR-UOV have no member in the 1.7 enumeration. Calling
Kyber "ML-KEM" or Dilithium "ML-DSA" would claim a standard conformance the code
does not have.

`RSA` is not a family in 1.7 either. The enumeration carries schemes
(`RSAES-OAEP`, `RSAES-PKCS1`, `RSASSA-PKCS1`, `RSASSA-PSS`, `RSA-X931`), and a bare
family name cannot say which one a `RSA_generate_key(2048)` call means, so `RSA`
stays without a family until a padding or mode is actually observed. `Keccak`,
`NTT` and `Double-Ratchet` are omitted for the same reason: every enum member that
looks close is a different algorithm.

`algorithmFamily` exists in 1.7 and not in 1.6. Under `--spec 1.6` it is
dropped, because 1.6 `algorithmProperties` does not define it and sets
`additionalProperties: false`, so emitting it is a validation failure rather
than a harmless extra. A 1.6 document therefore says less; it never says
something different, and it keeps the same `serialNumber`, because the identity
names the inventory rather than the rendition.

### Parameter set and curve (`parameterSetIdentifier`, `curve`, `ellipticCurve`)

Two fields are read from the identifier that stated them, and one is a mapping:

- `parameterSetIdentifier` appears when the name states the set: `ML-KEM-768`
  gives `768`, `ML-DSA-65` gives `65`, `ffdhe2048` gives `2048`. A bare `AES`
  gets nothing, because the key size inside one cipher-suite name is a property
  of that suite, not of every AES call in the tree.
- `curve` carries the curve the name states, in the registry spelling:
  `EC-P-256` gives `P-256`, `ECDH-x25519` gives `X25519`.
- `ellipticCurve` is that curve as a 1.7 enumeration member: `nist/P-256`,
  `secg/secp384r1`, `brainpool/brainpoolP512t1`, `other/Curve25519`. A curve the
  enumeration does not carry gets `curve` and no `ellipticCurve`, because the
  field is an enum and the nearest member is a different curve. This is the same
  rule as `algorithmFamily`: omit, do not approximate.

`ellipticCurve` exists only in 1.7. `curve` and `parameterSetIdentifier` exist in
both, so a 1.6 document keeps two of the three and says so by omission rather
than by an empty value.
Scans:
- `package.json` dependencies (declarative rule table)
- Source files (`.js/.cjs/.mjs/.ts/.tsx/.jsx`) via regex patterns

Output: a CycloneDX 1.7 JSON with `cryptoProperties` (asset type,
primitive, quantum security level) and `evidence.occurrences` (file
paths + line numbers, capped at 50 per algorithm, deduplicated).
Pass `--spec 1.6` to emit the previous schema version instead.

### 2. Diff two CBOMs

```
npx cbom-tools diff cbom-before.json cbom-after.json
```

`cbom-diff` is still installed as a standalone alias.

Exit codes:
- `0` — no changes
- `1` — informational changes (algorithm properties moved)
- `2` — warnings (algorithm removed, new classical reference), or file/parse error
- `3` — a quantum-vulnerable algorithm was newly introduced (requires both CBOMs)

Exit 3 follows the definition agreed in [#43](https://github.com/Lennonhaha/fibemate-tools/issues/43):
an algorithm whose `fibemate:quantumSecurity:level` is `vulnerable` appears in the
after CBOM but not in the before CBOM. Two consequences are deliberate:

- An algorithm that was already vulnerable and stays vulnerable is not a
  regression, so it never turns the build red.
- A single-CBOM scan has no baseline to compare against, so it stays at exit 1.
  Otherwise the first scan of a legacy codebase would light up every historical
  finding at once.

The level is read from `component.properties` (`fibemate:quantumSecurity:level`),
which is where `cbom-scan` writes it; `cryptoProperties.quantumSecurity.level` is
accepted as a fallback for hand-written CBOMs. A missing or malformed level stays
unknown — it is never inferred from the algorithm name.

### 3. Compliance view (密评 self-check report)

A CBOM answers "what cryptography is in this tree". A 密评 reviewer asks a
different question: "is what is here the kind of algorithm the regulation
requires, and where is the rest". `compliance` reads a CBOM and writes a
Markdown report that answers the second question without pretending to answer
the first.

The rule table behind each verdict, and the things the tool refuses to decide, are
written down in
[docs/compliance-methodology.md](https://github.com/Lennonhaha/fibemate-tools/blob/main/cbom-tools/docs/compliance-methodology.md); read it before
quoting a verdict in a review.

Which clauses of GB/T 39786-2021 these verdicts can speak to, and which ones they
cannot, are laid out in
[docs/gb-t-39786-mapping.md](https://github.com/Lennonhaha/fibemate-tools/blob/main/cbom-tools/docs/gb-t-39786-mapping.md). It maps only the third
level (chapter 8) where the clause text could be checked; the fourth level is left
unmapped rather than paraphrased from a guessed structure.

```bash
cbom-tools scan --dir ./project --out cbom.json
cbom-tools compliance --bom cbom.json --dir ./project --out 密评自查报告.md

# the same report, with absolute paths masked
cbom-tools compliance --bom cbom.json --dir ./project --out report.md --redact
```

Pass `--redact` when the report leaves the machine it was generated on. The
absolute scan root and any absolute evidence location become `<redacted>`, and
the report says so in section 1. Relative paths are kept: the relative part is
the finding, the prefix is the leak. The flag changes presentation only - the
verdicts and the counts are identical either way.

A worked example on a five-file Python project, including the full redacted
report, is in [docs/redact-example.md](docs/redact-example.md).

Section 3 answers the three questions a reviewer asks first, each with a verdict,
before any table is shown:

| block | question | verdicts |
| --- | --- | --- |
| 3.1 算法强度 | is what is here the kind of algorithm the regulation requires? | 合规 / 建议整改 / 高风险 / 无法判定 |
| 3.2 硬编码风险 | is key material sitting in the tree? | 合规 (PEM blocks only) / 高风险 / 无法判定 |
| 3.3 加密存储边界 | is the data that should be encrypted actually encrypted? | **无法判定**, always |

The third block is the one worth arguing about. An algorithm inventory cannot see
a data flow: it does not know which fields land on disk, whether keys and
ciphertext share a place, or which links carry what. Answering it would require a
data classification and a storage inventory this tool never collects, so the
report says so and leaves the question to a human. `无法判定` is not a polite
pass.

Below the verdicts, the report groups every algorithm into one of five buckets —
approved (SM2/SM3/SM4/SM9/ZUC), not approved (including post-quantum families),
deprecated (MD5, SHA-1, DES...), construct (NTT, Double Ratchet — not algorithm
bodies), unknown — and lists evidence locations for each.

Three properties are deliberate, because the alternative is a document that
flatters its reader:

- **It does not score.** GB/T 39786-2021 sets requirements per level across four
  technical domains. An inventory is an input to an assessment, never the
  assessment.
- **It does not reuse `quantumSecurity.level` as a compliance verdict.** That
  field is a different axis: SM3 and SM4 are marked `weak` there because Grover
  halves their margin, and both are approved 商用密码算法. Reading the two axes
  as one produces "SM4 is weak", which is true and useless.
- **It does not identify key length.** The scan is file-level. `RSA` in the CBOM
  is RSA — not RSA-1024, not RSA-2048. If a finding depends on the key size, a
  human has to measure it.

With `--dir` it also counts PEM private-key blocks (`-----BEGIN … PRIVATE
KEY-----`) as a fact about the tree. It does not judge whether the key is live,
and it does not claim to find hex blobs, `.env` secrets, or key-derivation
logic. The report lists what it did not assess as a separate table rather than
letting omission read as a pass.

## Exit codes

A scan that cannot run must not look like a scan that found nothing.

| code | `cbom-tools scan` | `cbom-tools diff` |
|---|---|---|
| 0 | scan completed | no changes |
| 1 | — | changes found (see severity) |
| 2 | usage error, unknown option or argument, bad `--spec`, `--dir` missing or not a directory, identity flags without `--component-name` | missing file, invalid JSON, bad argument |
| 3 | — | critical change |
| 4 | — | CBOM could not be loaded |

An unrecognised flag or stray positional argument exits 2 with usage on stderr instead of falling back to scanning the current directory. `cbom-scan --version` (also `-v` / `version`) prints `cbom-tools <version>` and exits 0 without scanning.

Until 0.2.7 a missing `--dir` printed an empty CBOM and exited 0. In a pipeline that reads as "no cryptography in this tree", so a typo in the path produced a clean result. It now exits 2. Per-file problems (unreadable file, file over 8 MB, unparsable `package.json`) are warned on stderr and the rest of the tree is still scanned — a partial inventory is reported as partial, never as empty.

## Testing

```
npm test              # 403 tests (402 pass, 1 win32-only skip), Node built-in node:test
npm run test:coverage # same suite, fails below the thresholds
```

**Coverage: 97.8% lines / 99.1% functions / 86.7% branches** (measured 2026-12-11 over the published source files; run `npm run test:coverage` for the current figures per file). CI enforces a floor of **90% lines, 90% functions, 80% branches**; the badge at the top reports the measured value, the gate is what makes it true tomorrow.

What the suite covers:

- **Negative controls** (`test/fixtures/evasion/`): ten forms that make an algorithm name hard to see at the call site — constant alias, array join, template interpolation, base64, hex escapes, split `require`, destructured import, Python `getattr`, C macro, string split across lines. Each fixture asserts the algorithm is still reported. This is the anti-false-compliance line: code that uses a weak algorithm must not produce an empty CBOM.
- **Fault tolerance**: missing `--dir` (exit 2), `--dir` pointing at a file (exit 2), 8 MB+ file skipped with a warning, unreadable file skipped with a warning, malformed `package.json` warned and skipped. None of these crash, and none of them pretend to be a clean scan.
- **Dispatcher contract** (`cli.cjs`): `--help`, `--version`, unknown subcommand, and exit-code passthrough for both binaries — the entry point `npx cbom-tools` uses was previously untested.
- **Existing contract tests** unchanged: schema validation against the vendored official CycloneDX schemas, `--spec` behaviour, provenance merge, CSV input, omission semantics.

One caveat stated as a caveat: the unreadable-file case is skipped on Windows, where `chmod` only clears the read-only bit and does not deny reads. It runs on the Linux CI job.

`test/spec-version.test.cjs` covers the `--spec` contract: the default is
1.7, both `--spec 1.7` and `--spec=1.7` are parsed, an unknown version exits
2 with the allowed list, the emitted document validates against the vendored
official schema for the version it claims, and switching versions does not
change the findings. Schemas are vendored under `test/fixtures`, so the suite
runs offline.

## Example (real output)

Scanning a repository before and after a PQC migration:

```
$ cbom-scan --dir ./repo-before --out before.json
cbom-scan: wrote 11 algorithms to before.json (CycloneDX 1.7)

$ cbom-scan --dir ./repo-after --out after.json --spec 1.6
cbom-scan: wrote 13 algorithms to after.json (CycloneDX 1.6)

$ cbom-diff before.json after.json
## CBOM Diff

Removed: none
Added: Keccak-256, SHA3-512

Exit code: 1
```

## Detected algorithms

Rule table covers 13 algorithms:

| Primitive | Algorithms |
|---|---|
| KEM | ML-KEM-768 (and aliases) |
| Signature | ML-DSA-65, SLH-DSA, SM2 |
| Hash | SHA-256, SHA3-256, SHA3-512, Keccak-256, SM3 |
| Symmetric | SM4 |
| Other | (extensible via source rules) |

Detection input:
- Package names (`@noble/post-quantum`, `sm-crypto`, etc.)
- API call patterns (`crypto.createHash('sha3-256')`, etc.)

## Listed in

- [CycloneDX tool center](https://github.com/CycloneDX/tool-center) -
  PR [#170](https://github.com/CycloneDX/tool-center/pull/170), merged.
- [awesome-cbom](https://github.com/RiccardoBiosas/awesome-cbom) -
  PR [#1](https://github.com/RiccardoBiosas/awesome-cbom/pull/1), merged.

A directory listing is a listing, not an endorsement, a certification, or a
review by the CycloneDX project.

## What this tool does NOT do

- ❌ Does NOT implement cryptographic algorithms
- ❌ Does NOT provide cryptographic operations (no keygen, encrypt, sign)
- ❌ Does NOT read or verify keys, certificates, or signatures
- ❌ Does NOT constitute a compliance certificate or audit

All cryptographic information is derived from CycloneDX SBOM
specification and public algorithm parameters. Static pattern matching
only — no cryptographic computation is performed.

The scan reads `.js/.cjs/.mjs/.ts/.tsx/.jsx`, `.c/.cc/.cpp/.cxx/.h/.hh/.hpp`,
`.py`, `.java`, `.go`, `.kt`, `.kts`, `.cs`, `.rs`, `.swift`, `.rb`, `.php`,
`.sh`, `.bash`, `.yaml/.yml`, `.json` and `.toml`. Lockfiles and dependency
manifests are skipped: a checksum ledger is not a usage, and a dependency
list is not an implementation. A CycloneDX document is skipped too —
otherwise pointing the scanner at a BOM reports its own reflection.

A shell script is read by its command arguments: `openssl enc -aes-256-cbc`,
`openssl dgst -sha256`, `gpg --cipher-algo AES256`. A command that is
commented out, printed by `echo` or `printf`, listed by `openssl list`, or
held in a variable is not a use. The print guard covers the quoted
arguments of that command, not the whole line: in
`echo "backing up" | openssl enc -aes-256-cbc` the string is printed and the
command after the pipe still counts.

A name has to be written for the scanner to see it. A cipher chosen from a
variable (`Cipher.getInstance(ALGO)`), a Go mode call whose block cipher is
built in another file, and `cryptography.io`'s split `algorithms.AES(...)` +
`modes.CBC(...)` are all invisible today. Each is a recall gap, not a clean
result; they are listed here so a report that omits them is not mistaken for
one that checked.

## Standards

Emits the [CycloneDX 1.7](https://cyclonedx.org/specification/overview/) CBOM
format by default, with 1.6 available via `--spec 1.6`. The specification is
maintained by [OWASP](https://owasp.org/) under Apache-2.0.

**Our output aligns with the latest CycloneDX 1.7 clarification (#1175): an omitted
`nistQuantumSecurityLevel` means unknown/unassessed, never 0.** The scan is file-level,
so it never asserts a NIST category — not even 0, which would claim that none of the
categories is met. Every emitted BOM carries the same sentence as a machine-readable
property, `fibemate:nistQuantumSecurityLevel:semantics`, so a consumer does not have to
guess what the absence means. The clarification is issue
[#1175](https://github.com/CycloneDX/specification/issues/1175) with the wording in PR
[#1177](https://github.com/CycloneDX/specification/pull/1177); both were open at the time
of writing, so treat this as aligning with a proposed clarification rather than a released
one. `cbom-diff` keeps the distinction too: an omitted value and an explicit `0` are
reported as a change, not as equal.

### Field semantics in the emitted BOM

`algorithmProperties.primitive` is always populated from `algo-metadata.json`
(all 67 entries at the time of writing); it is a table lookup, not an inference
made by the scanner.

`oid` is absent because the metadata table has no OID column. Absence therefore
means "not recorded in this table", not "this algorithm has no OID" and not
"unknown algorithm". Adding OIDs is a data change, separate from the scanner.

`nistQuantumSecurityLevel` is deliberately not emitted. A file-level scan cannot
justify a NIST category for an algorithm, and `0` would assert that none of the
categories is met; unknown/unassessed is the only defensible value. The
machine-readable property above carries that meaning.

These are symptoms of one shape (a valid CBOM that is less faithful than it could
be), but not one cause. A .NET emitter that drops fields and this tool's missing
`oid` both produce absent data; the former loses data it had, the latter never had
an OID table. The absent `nistQuantumSecurityLevel` is a third case: deliberate
omission, not data loss. Keeping the causes separate matters when deciding whether
the fix belongs in the emitter or in the metadata source.

### How that lines up in time

| Date | Event |
|---|---|
| 2026-09-26 | `cbom-scan` v0.1.0 (`55dffbc`) ships without ever emitting `nistQuantumSecurityLevel`. The field appears only in `cbom-diff`, which compares with `!==` — so an omitted value and `0` were already distinct in this tool. |
| 2026-10-25 | CycloneDX issue [#1175](https://github.com/CycloneDX/specification/issues/1175) raises the gap: `0` cannot express "not evaluated". |
| 2026-10-26 | PR [#1177](https://github.com/CycloneDX/specification/pull/1177) proposes the wording for 1.7; this repository adds explicit-zero / omitted / family-only fixtures (#89) and round-trip evidence (#114). |
| 2026-10-30 | CycloneDX merges [#1186](https://github.com/CycloneDX/specification/pull/1186), restricting the 2.0 range to 0-5 because `6` had no defined meaning (issue #1185, not ours). |
| 2026-11-11 | Every emitted BOM carries `fibemate:nistQuantumSecurityLevel:semantics`, and `test/omission-semantics.test.cjs` pins both halves: the scanner never emits the field, and the differ never folds absence into `0`. |

The first row is the part worth stating plainly: the omission predates the discussion by a
month. What the discussion added was not the behaviour but the *wording* that tells a
consumer what the absence means.

## License

Apache-2.0