# Changelog

Entries start at 0.2.7; earlier releases predate this file. Versions follow
[Semantic Versioning](https://semver.org/), and this tool is pre-1.0, so the
minor number moves for behaviour changes.

## 0.3.8 — 2026-12-27

### Fixed
- **`npm test` fails clearly on the npm tarball instead of reporting a
  false green.** Tarballs up to 0.3.7 ran `node --test` via `scripts.test`
  while `test/` was not in `files`, so running `npm test` after unpacking
  the published package found 0 tests and exited 0. `guard-tests.cjs` is
  now shipped in `files` and drives both `test` and `test:coverage`: when
  `test/` is present it runs the suite (and coverage floors 90/90/80);
  when `test/` is absent from a package install it exits 1 with an
  explicit message (Tests are not shipped in the npm package, plus the
  source repository URL) instead of passing with zero tests. An unknown
  guard mode exits 2. (#327)

## 0.3.7 — 2026-12-20

### Fixed
- **HKDF is counted when a file names it itself.** The 0.3.6 rule matched
  `\bhkdf(?:sync)?\b`, which cannot cross a word boundary, so `hkdfExtract`,
  `hkdfExpand` and `hkdf_extract` never matched — the names a file gives its
  own helpers. The three files named in #307 reported no HKDF component at
  all. The rule now matches the identifier, and a lookbehind keeps a longer
  name from counting: `myhkdfExtract` and `sha256hkdf` are not the algorithm.
  Measured on the FIBEMATE tree, components stayed at 57, HKDF occurrences
  went 36 -> 61 across 15 -> 18 files, and the three files gained are exactly
  the three in the issue. Recall is unchanged for `hkdf()`, `crypto.hkdfSync()`
  and the `HKDF-SHA256` string.
- **A generic type argument is not a DSA use.** `TRet<DSA>` in an ML-DSA file
  is a type parameter, not a call to the classic algorithm; four such lines
  were reported as DSA (#308). The guard is scoped to DSA, so `x < DSA`,
  `'DSA'` and `createSign('DSA')` still report. A file that writes
  `DSA_generate_parameters_ex(...)` is now recognised too: the OpenSSL rule
  did not cover that shape at all.

### Clarified
- **Standalone spellings only, still.** The 0.3.6 scope note holds for the
  other primitive: compound names such as `xsalsa20Encrypt` and
  `xsalsa20_poly1305_open` are not matched. That is the same gap as #307 on a
  different algorithm and is not addressed here.
## 0.3.6 — 2026-12-20

### Added
- **XSalsa20 and HKDF are detected.** `xsalsa20` (including the
  `XSalsa20-Poly1305` pair, which reports both halves instead of only the MAC)
  and `hkdf` / `HKDF-SHA256` / `crypto.hkdfSync`. Both had zero detections in
  two independent trees: 18 and 33 hits on a public Rust/Go/Thrift repository,
  and 250 `hkdf` hits across 65 files in this project's own repository (#303).
  The component is named `XSalsa20`; its CycloneDX family is `Salsa20`, because
  the 1.7 `algorithmFamily` enum has no `XSalsa20` entry. Neither rule adds
  parameter context: `xsalsa20` and `hkdf` are not English words, and a cipher
  chosen by a variable is still left unreported rather than guessed.

### Scope of the two new rules (2026-12-20 correction)

- **Both rules match standalone spellings, not compound identifiers.** `HKDF`
  is matched as `hkdf`, `hkdfSync`, `HKDF` and `HKDF-SHA256`; `XSalsa20` as
  `xsalsa20`. A name that glues either to a suffix with a letter, digit or
  underscore — `hkdfExtract`, `hkdfExpand`, `hkdf_extract`, `xsalsa20Encrypt` —
  is not matched, because each pattern ends on a word boundary. Those are the
  names hand-written implementations use.
- **This is not only the declaration rule (#291).** A fixture that calls
  `hkdfExtract(...)` and declares nothing in the file still reports 0
  algorithms. Re-measured against fibemate `5defbd65`, the three files named
  in #307 still report no HKDF component, and in all three the only text the
  pattern matched was comments, which the scanner strips. Fixing #307
  therefore needs identifier matching, not just a softer suppression rule.

### Clarified
- **"Complete" describes agreement between the rules, the catalogue and the
  hierarchy, not coverage of every published algorithm.** The drift test compares
  those three layers to each other, so a primitive absent from all three is
  invisible to it: #303 is the known gap, where two primitives that occur
  hundreds of times in real source are in none of the layers. Reads as coverage
  claims in earlier notes should be taken in that narrower sense.

### Fixed
- **A name the code chooses is not a name the code uses.** A Python docstring is
  blanked like a comment (in place, so line numbers and offsets do not move); a
  declaration name (`class MlKem768Session`, `def mldsa65_sign`, `const mlkem768 = ...`)
  is not evidence; and a reference through a name the file declares is not a second
  one. A docstring is only blanked in statement position, where PEP 257 puts it:
  a triple-quoted string handed to a function (`ctx.set_ciphers("""ECDHE-RSA-AES256-GCM""")`)
  is data and stays readable, and a member call such as `mlkem.encapsulate()` through
  a declared binding is still a use. Four ShorList forms that name a post-quantum
  family and call a classical
  primitive (`SL-7250`, `SL-7253`, `SL-7254`, `SL-7257`) are no longer reported as a
  use, and the two positive forms this rule first cost (`SL-1154`, `SL-3557`) are
  hits again through the fix below.
- **The narrowing cost two hits; both are recovered.** Measured on ShorList 0.4.1
  against 0.3.5, the rule above took `SL-1154` (`crypto.createECDH('secp521r1')`)
  from hit to parent-only and `SL-3557` (`pkcs11-tool --key-type RSA:2048`) from hit
  to miss. Neither was washing. The first had only ever been recognised through the
  variable's own name (`const ecdh = ...`), because `\becdh\b` cannot see the
  letters inside `createECDH`; the second was read as a type declaration because
  `DECLARES` matched the `type` inside the `--key-type` flag. `createECDH` is now an
  explicit rule, and a declaration keyword no longer matches when a hyphen precedes
  it. Both forms are hits again and the decoys stay at 0/180.
- **Signature schemes keep the hash they name.** `rsa_pkcs1_sha1` now yields
  `RSA` plus `SHA-1`, and `ecdsa_sha256` yields `ECDSA` plus `SHA-256`, the
  same way the cipher-suite reader already treats a trailing `_SHA` suffix.
  JWA `alg` values (`RS256`, `PS256`, `ES256`, `ES256K`, `ES384`, `ES512`)
  carry their digest as a separate component too. The reader does not invent
  a hash: `ssh-rsa` stays `RSA`, and `ed25519` / `ed448` / `ecdsa_sha2_nistp256`
  gain no `SHA-*` component. `ssh-ed25519` now reports the same
  `EdDSA-Ed25519` name as the bare `ed25519` rule, so it is one component
  rather than `EdDSA` plus `EdDSA-Ed25519` (#257).

### Changed
- **The P-256 trust rule is now operator-confirmed.** Cloudflare's 2026-12-11
  post, *Ahead of the deadline: How Cloudflare is upgrading your domain's
  cryptography*, upgrades `chrome-p256-ca-2027` / `CERT-TRUST-2027` from
  `media-report` to `official (operator blog)`. It records three dates:
  2027-01-15 (Cloudflare's own reissue target), 2027-02-23 (Windows distrust of
  P-256 roots) and 2027-03-15 (Chrome / Edge / Apple reject P-256 CA chains).
  `EC-256-INTERPRETATION` stays an analyst reading, not an NSA finding.

### Added
- **One source for the dated constraints.** `cbom-compliance` section 8 and the
  `observations` curve rows now read the same `data/policy-constraints.json`
  instead of each keeping a copy of the same facts. An entry names the label each
  view prints (`ids`), so the 2027-03-15 trust change is `CERT-TRUST-2027` in the
  report and `chrome-p256-ca-2027` in the reader. Editing a date in the JSON moves
  both views; a test compares each view's output against the file, so a
  re-inlined copy fails. The section 8 table also gained an effective-date column
  so the date is visible, not only quoted inside prose.
- **`test/pack-tarball.test.cjs` — the published tarball is the test subject.**
  It packs, installs into an empty directory, then asks the installed CLI the
  three questions (`observed` / `not-observed` / `unclear`) and checks that
  `data/policy-constraints.json` and `data/ngcc-attack-index.json` are inside the
  package. This is the regression test for the 0.2.1 tarball failure (a runtime
  file missing from `files[]`), and for paths that only resolve when cwd is the
  repo.
- **`scripts/verify-gate-red.cjs` — prove a gate can fail.** Applies one exact
  edit, requires the gate to exit non-zero, then restores the file and refuses to
  report success unless the bytes match (`Buffer.compare === 0`). Exit codes:
  `0` red-and-restored, `1` edit did not match exactly once, `2` gate stayed
  green, `3` restore mismatch. Used this round to show the shared JSON is really
  read: changing a non-conclusion string in the data turns
  `test/cbom-compliance.test.cjs` red.
- **`cbom-tools observations` — named algorithms with public cryptanalysis, and
  named curves with dated constraints.** Two reference rows, same three states,
  same "no verdict" rule.

  - Names: `Origami` and `VDOO` are looked up in dependency manifests
    (`package.json`, `requirements*.txt`, `Cargo.toml`, `go.mod`) and in source
    text. A hit cites the paper (ePrint 2026/2390, ePrint 2026/2528), the attack
    in one line, the authors' cost figure, and the paper's own boundary. The
    cost is printed as *authors, not reproduced* — no attack is run here.
  - Curves: `P-256` / `secp256r1` / `prime256v1` carries the dated constraints
    that name it (Chrome/Edge 2027-03-15, CNSA 2.0 2027-01-01, NIST IR 8547
    2030), each with its scope; `P-384` / `P-521` gets its own row plus a note
    that a longer classical curve is not a post-quantum answer. Constraint
    metadata lives in `data/policy-constraints.json`, which is now in `files[]`
    so it ships with the package.

  Manifests are read by name so a `.txt` requirement list is not skipped, and
  `go.mod` is recognised without an extension. Word-boundary matching keeps
  `origamiish` and `P-2560` from counting as hits. Both rows are observations:
  they cannot fail a build, and they do not say the tree violates the rule.

- **`not-observed` carries its own hint, and the Chrome rule carries its level.**
  A row that did not find the token now returns `hint` ("not found in the files
  read does not mean the algorithm is unused or disabled") in JSON and in the
  printed output, so a consumer cannot read the status alone. The P-256 row
  states that the rule governs CA signing keys, not leaf certificates, and
  separates the reported 2027-03-15 deadline from Mozilla's P-384 preference,
  which is a roadmap. `chrome-p256-ca-2027` is labelled `official (operator
  blog)` on the 2026-12-11 Cloudflare post, matching `CERT-TRUST-2027` in
  `cbom-compliance`.

  These strings are pinned by tests rather than by review: deleting
  `authors, not reproduced`, editing the VDOO id to `2026/2178`, or dropping a
  `notConcluded` string each turns the suite red.

- **`cbom-compliance` — external constraint association (section 8 of the
  report).** Curves already recorded by the scanner (`EC-P-256` → `P-256` /
  `nist/P-256`, P-384 / P-521, X25519, Ed25519) are associated with four
  external statements: the analyst interpretation of the NSA ECDH/ECDSA
  inventory list, the reported 2027 ECDSA P-256 CA trust change, the CNSA 2.0
  procurement preference for P-384 / P-521, and Cloudflare's official 2027
  post-quantum target. Every association carries its evidence level in the
  output, and every rule carries a `notConcluded` string that is printed with
  it. Components with no recorded curve are never matched by a curve rule.
  This is an association layer, not a verdict: it does not enter the three
  judgements and does not change any bucket.

- docs: `observations` states explicitly that its rules are reference observations,
  and that promotion to a finding requires a false-positive evaluation on a
  labelled baseline first.

- **`cbom-tools observations` — hybrid PQC names in local configuration.**
  Reports `X25519MLKEM768` in TLS/Go configuration and
  `mlkem768x25519-sha256` / `ssh-mldsa44-ed25519` in SSH configuration, with
  file and line. Three states (`observed`, `not-observed`, `unclear`), because
  "the token is not in the files I read" is not "the algorithm is off": a
  runtime default or a `sshd -T` value is invisible here, and the output says
  so. Commented lines and `-`/`!` exclusions are never counted as uses; an
  exclusion is reported as an exclusion. No verdict, no red finding.

- **CBOM minimum elements, P0.** Three of the twelve baseline elements, each
  with its own commit:

  - `metadata.component` — the BOM subject, from `--component-name`,
    `--component-version`, `--component-type` and `--supplier`. Omitted when
    not declared, because a directory name is not an identity. Version, type or
    supplier without a name exits 2 instead of being silently dropped.
  - `serialNumber` — a version-8 UUID derived from the subject and components,
    so an unchanged tree keeps its identity across runs, timestamps and spec
    versions, while a changed tree does not.
  - `algorithmProperties.algorithmFamily` — the 1.7 enumeration member for 49 of
    the 70 metadata entries (`ML-KEM`, `SHA-2`, `ECDH`, ...). The other 21 are
    omitted rather than approximated: 1.7 has no member for HQC, BIKE,
    FrodoKEM, NTRU, Kyber, Falcon, Dilithium, MAYO and friends, and calling
    Kyber "ML-KEM" would claim a conformance the code does not have.

  `algorithmFamily` does not exist in 1.6, whose `algorithmProperties` sets
  `additionalProperties: false`, so it is dropped under `--spec 1.6`. A 1.6
  document says less; it never says something different.
  - `parameterSetIdentifier`, `curve` and `ellipticCurve` — read from the
    identifier that stated them (`ML-KEM-768` -> `768`, `EC-P-256` ->
    `P-256` / `nist/P-256`, `ECDH-x25519` -> `X25519` / `other/Curve25519`).
    A bare `AES` gets no parameter set: the size inside one suite name is a
    property of that suite, not of the algorithm. `ellipticCurve` is 1.7-only
    and follows the same omit rule as `algorithmFamily`.
- **Registered identifiers are now read as cryptography.** A TLS cipher suite,
  a supported group, a curve name, an SSH/IKE group, a JWA `alg` value and a
  signature scheme each name an algorithm without ever writing its canonical
  name. 0.3.2 saw none of them. A new `registry-identifiers.cjs` decomposes
  each identifier into the algorithms it names:

  | identifier | reported as |
  | --- | --- |
  | `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` | `ECDH`, `RSA`, `AES` |
  | `TLS_GROUP = "ffdhe2048"` | `DH-ffdhe2048` (size 2048) |
  | `ssl_ecdh_curve secp384r1` | `EC-secp384r1`, `ECDH-secp384r1` |
  | `PURPOSE_SIGN` + `secp384r1` | `EC-secp384r1`, `ECDSA` |
  | `X25519MLKEM768` | `X25519`, `ML-KEM-768` |

  A curve alone still reports as a curve (`EC-P-256`): only a key-agreement or
  signing context on the same line adds the `ECDH`/`ECDSA` component, because
  the curve does not choose the role. See `docs/adr-0002-registry-identifiers.md`.

### Changed

- **`Ed25519` and `Ed448` components are named `EdDSA-Ed25519` and
  `EdDSA-Ed448`**, matching the `<family>-<parameter>` shape the rest of the
  dictionary uses. A consumer that matched the old names must update; the
  algorithm and its evidence are unchanged. The monocypher `crypto_sign` and
  `crypto_check` rules emit the new spelling too.

### Fixed

- **A mention is no longer reported as a use.** Names inside comments, log and
  print arguments, deny-lists (`BLOCKED_`, `REJECTED_`, `$rejected`), an off
  switch keyed by the name (`{"Ed448": False}`), `#undef`, a preceding
  `TODO`/`not`/`deprecated`, an excluded cipher-list element (`!ECDSA`,
  `DEFAULT:-X25519MLKEM768`), and a JSON policy object whose `"Effect"` is
  `Deny` are now silent. `hashlib.md5(data, usedforsecurity=False)` is still a
  use: the switch is keyed on the *name*, and there the name is not the key.

  CycloneDX has no not-a-use marker, so suppression is omission; the reasoning
  is in ADR-0002 §2.2.

### Measured

Against the ShorList catalogue (0.3.1, 1,429 positive forms, 172 decoys, one
scanner-error-free run):

| | 0.3.2 | 0.3.3 |
| --- | --- | --- |
| positive forms recognised | 203 | 807 |
| decoys reported as a use | 16 | 0 |
| form on the literal's line, wrong family | 4 | 0 |
| role correct (where a role is stated) | 160/181 | 581/714 |
| size correct (where a size is stated) | 0/53 | 119/208 |

### Fixed

- Five ordinary spellings of AES-CBC are now the same AES-CBC component.
  A red test on 2026-11-26 ran the five ways a real codebase names the
  cipher and found exactly one of them was visible:

  | spelling | before | after |
  | --- | --- | --- |
  | `createCipheriv("aes-256-cbc")` | AES-CBC | AES-CBC |
  | `Cipher.getInstance("AES/CBC/PKCS5Padding")` (.java) | — | AES-CBC |
  | `cipher.NewCBCEncrypter(block, iv)` (.go) | — | AES-CBC |
  | `AES.MODE_CBC` (.py) | — | AES-CBC |
  | `cipher: AES_CBC` (.yaml) | — | AES-CBC |
  | `"AES-CBC"` literal (.js) | — | AES-CBC |

  Three separate causes, fixed separately: the extension gate never opened
  `.java`, `.go`, `.yaml`, `.json` or `.toml`; the Node call-site reader was
  the only shape understood; and the name rules all required a key size, so
  the canonical spelling matched nothing.

  The mode is only attached where it is real. `RSA/ECB/PKCS1Padding` reports
  RSA and no AES-ECB, because that middle field is a padding scheme;
  `DES.MODE_CBC` is not AES; a Go file that names both `aes.NewCipher` and
  `sm4.NewCipher` reports neither as a mode, because the pairing is a guess.

  Scan set: `.java`, `.go`, `.kt`, `.kts`, `.cs`, `.rs`, `.swift`, `.rb`,
  `.php`, `.yaml`, `.yml`, `.json`, `.toml` added, plus `.cc`, `.cxx`, `.hh`
  to match the comment stripper. Two categories are refused on purpose:
  lockfiles (an `integrity: sha512-…` line is a tarball digest, not a use of
  SHA-512) and dependency manifests (read by the manifest pass; scanning
  them again would turn "depends on X" into "uses X"). A CycloneDX document
  is skipped with a warning, otherwise a scanner pointed at a BOM reports its
  own reflection.

  SM4 gained the six mode components the JCE and config spellings need
  (`SM4-CBC`, `-CTR`, `-CFB`, `-OFB`, `-ECB`, `-GCM`), so `SM4/CBC` no
  longer degrades to a mode-less SM4.

- `fibemate:implementationLanguages` follows the file the hit was found in.
  A Java call site used to report `javascript` because the metadata table
  records where the reference implementation lives, and the extension map
  did not know `.java`. The metadata value is now only a fallback for a
  component known from a dependency manifest, where no file was read; a hit
  that exists only in a data file (`.yaml`, `.json`, `.toml`) claims no
  language rather than borrowing one.

- One fact, one occurrence. A mode rule sees `SM4/CBC` inside the JCE string
  `SM4/CBC/PKCS5Padding`, and the JCE reader sees the whole literal; on the
  same line the shorter symbol is dropped. The committed sample BOM is
  regenerated accordingly (that is the only change to it).

Known limits, stated rather than papered over: a JCE transformation held in
a variable, and a Go mode call whose block cipher is named in another file,
are both invisible. The Python rule covers `AES.MODE_*`; `cryptography.io`
(`algorithms.AES(key), modes.CBC(iv)`) is not covered yet.

## 0.3.5 — 2026-12-05

### Fixed

- Shell scripts: a name printed by `echo` or `printf` is no longer read as a
  use. 0.3.4 added `.sh` and `.bash` to the scan and exposed the bare-name
  rules to quoted log text, so `echo "key_type=rsa ..."` produced an RSA
  component. The guard is scoped to the quoted arguments of a print command,
  not to the line, so a real command after a pipe on the same line
  (`echo "backing up" | openssl enc -aes-256-cbc`) still counts.
- A shell command read from an argument now reports the line the command is
  on, not the line of the separator that precedes it.
## 0.3.4 — 2026-12-05

### Added

- **Shell scripts are read by their command arguments.** `.sh` and `.bash` are
  scanned, and `openssl enc -<cipher>`, `openssl dgst -<hash>` and
  `gpg --cipher-algo/--digest-algo <name>` are read as evidence. The library
  readers could not see these: the name is glued to a leading `-`, and the
  call-site readers look for `(`. A commented-out command, a command printed
  by `echo`, a listing (`openssl list`), and a cipher held in a variable stay
  silent. `fibemate:implementationLanguages` reports `shell`.

## 0.3.2 — 2026-11-23

### Fixed

- Comments no longer count as algorithm evidence. On liboqs (1.94 M lines,
  commit `8c7f659`) the scanner reported 18 occurrences of deprecated
  algorithms and the compliance report concluded 高风险; all 18 were prose.
  Fifteen were the `DSA` inside `ML-DSA` / `SLH-DSA` written with a space, or
  inside a doc comment; three were the ARM instruction name `SHA1` in a NEON
  comment. `stripComments()` now blanks comment ranges before matching, keeps
  every newline (so line numbers still point at the raw file), and leaves
  string literals alone - `createHash('md5')` is evidence, a comment is not.
  A space-separated PQC family name no longer degrades to the legacy name.
  Result on the same tree: `DSA` and `SHA-1` drop to zero, the verdict moves
  from 高风险 to 建议整改, and scan cost is +18% (3.98 s vs 3.38 s) with peak
  RSS 70 MB vs 58 MB.
- Added the OpenSSL DSA call shapes (`DSA_sign(`, `DSA_verify(`,
  `DSA_do_sign(`, `DSA_do_verify(`). The bare `\bdsa\b` rule cannot see them
  because `_` is a word character, so a file that called the API without ever
  naming the type was reported clean.

### Changed

- Coverage toolchain: `c8` 10.1.3 -> 12.0.0, with `overrides` pinning
  `glob` to 14.0.6 and `minimatch` to 11.0.9. Before this, `npm audit` on this
  package reported 4 moderate advisories
  (`GHSA-3g3m-2fjr-6pw4`, `GHSA-g3hv-75wg-m249`) reached through
  `c8 -> test-exclude -> glob -> minimatch`; `npm audit fix --force` would have
  "fixed" them by downgrading `c8` to 9.1.0. After the upgrade and the pins,
  `npm audit` reports 0 vulnerabilities and `npm run test:coverage` still meets
  its 90/90/80 thresholds.

### Note on coverage

Three components disappeared on liboqs: `Dilithium`, `MQOM`, `UOV`. Every one
of their occurrences was prose (a paper citation, a credit comment, a sentence
about the UOV implementation), so their removal is the intended effect. Their
real identifiers (`OQS_SIG_alg_uov_...`) still need compact-identifier rules
like the existing FrodoKEM/McEliece ones; that is a recall gap this change does
not close, and it is not a reason to keep matching comments.

### Added

- `docs/compliance-methodology.md`: the rules behind the three judgements
  (bucket precedence, verdict table, the PEM-only scope, why block 3.3 is always
  `无法判定`), the four-value vocabulary, what part of GB/T 39786-2021 is used,
  and the change-control requirements for the decision table. Method only - no
  behaviour change, no version bump.
- `compliance` now opens with three judgements (算法强度 / 硬编码风险 / 加密存储边界)
  and a four-value vocabulary: 合规 / 建议整改 / 高风险 / 无法判定. The third
  judgement is always 无法判定: an algorithm inventory cannot see a data flow, and
  a made-up verdict there would be the first thing a reviewer catches.

### Added: a compliance view that refuses to grade

`cbom-tools compliance --bom cbom.json --dir ./project --out report.md` turns a
CBOM into a Markdown self-check report oriented at 密评 review. Five buckets
(approved / not approved / deprecated / construct / unknown), evidence locations
per algorithm, an explicit "not assessed" table, and no score.

Two failure modes this is written against:

- Reading `quantumSecurity.level` as a compliance verdict. SM3 and SM4 are
  `weak` on that axis (Grover) and approved on the other. The report states the
  two axes separately; `test/cbom-compliance.test.cjs` asserts the SM4 case
  specifically, and a mutant that treats quantum-weak as deprecated turns the
  suite red.
- Reporting an empty scan as a clean result. An empty CBOM says "not found",
  not "compliant", and the test asserts the wording.

PEM private-key blocks are counted when `--dir` is supplied. Key length,
key lifecycle (GB/T 39786-2021 Annex B), RNG quality, module certification,
protocol correctness and side channels are listed as not assessed instead of
being silently out of scope.

## 0.3.1 - 2026-11-18

### Fixed: compact liboqs / PQClean identifiers were still invisible

Issue #186 measured the dictionary gap on canonical names (`FrodoKEM-640-AES`). Those
are matched. The identifiers a vendored implementation directory actually contains are
not: liboqs and PQClean glue the family to its parameter set with an underscore or with
nothing at all.

| source line | before | after |
|---|---|---|
| `OQS_KEM_alg_frodokem_640_aes` | nothing | FrodoKEM |
| `pqclean_mceliece348864_clean` | nothing | Classic-McEliece |
| `OQS_KEM_alg_ntruprime_sntrup761` | nothing | NTRU-Prime |
| `crypto_kem_ntruhps2048509_keypair` | nothing | NTRU |

A word boundary cannot match these: `_` and digits are word characters, so
`\bfrodokem\b` sees `FrodoKEM-640-AES` and not `frodokem_640_aes`. The new rules take
the separator as part of the match and exclude `-`, so the canonical spelling is still
handled once, by the existing rule, instead of producing a second occurrence on the
same line.

Verification:

- `node --test test/legacy-recall.test.cjs`: 10 tests pass, including the two new ones
  (the compact fixture must yield exactly the four families; a prose fixture must yield
  none).
- The negative control is real, not asserted: the 0.3.0 scanner reports 0 components on
  `fixtures/liboqs-compact/`; the patched one reports the four families.
- `npm test`: 155 tests, 154 pass, 1 skip (the existing Windows chmod case).

## 0.3.0 — 2026-11-16

### Changed (output): source confidence no longer depends on `params`

`evidence.identity[].confidence` was computed as `params !== null ? 0.9 : 0.7`, so a
family-level name (`ML-KEM`, `SHA-256`, `Ed448`) scored 0.7 while its parameterised
sibling (`ML-KEM-768`) scored 0.9 — and a dependency that merely appears in
`package.json` scored 0.7 too. Three different statements, one number, and the one that
mattered most read backwards: the flagship post-quantum detections looked like the
weakest evidence in the document. The tutorial shipped that reading in its own example
(`ECDH`, seen in source, shown as 0.7).

Confidence now follows the technique that established the name, which is what the
CycloneDX field means:

| technique | confidence | why |
|---|---|---|
| `source-code-analysis` | 0.9 | a token in code: the algorithm is used at that site |
| `manifest-analysis` | 0.7 | a declared dependency: capability, usage unproven |

`identity.confidence` is still the maximum over its methods. `params` keeps its other
job — deciding which match may absorb a covered generic one — and no longer touches
scoring. Name specificity is carried by `name` and `cryptoProperties`, which is where a
consumer looks for it. Decision record: `docs/adr-0001-confidence-model.md`.

No schema change, no API change, no CLI change. Components previously at 0.7 because
their name had no parameter family now report 0.9 when seen in source; manifest-only
components stay at 0.7. A test asserts the invariant that matters: changing any
dictionary `params` value must not move a confidence value.

### Added: the sample BOM is regenerated from a pinned fixture, and CI proves it

`cbom-cyclonedx.json` was produced from a demo project that no longer exists and had
been frozen at 0.2.1 while the format changed under it — a checked-in artifact
describing behaviour the code no longer had. It is now generated from
`fixtures/sample-project/` with `SOURCE_DATE_EPOCH` pinned
(`scripts/gen-sample-cbom.cjs`), and `scripts/check-sample-cbom.cjs` fails CI when the
committed bytes differ from a fresh scan, naming the components that moved.

## 0.2.9 — 2026-11-16

### Added: the algorithm dictionary is complete and tested for drift

`algorithm-hierarchy.cjs` covered the NIST post-quantum families but not
most of what the legacy rules emit. A name with no entry still produced a
component, so the omission was invisible: it only lost generic/specific
absorption (`camellia-256-cbc` shipped as both `Camellia-256` and
`Camellia`) and dropped to 0.7 source confidence.

The dictionary now covers every name a rule can emit — classical hashes,
block ciphers, Poly1305, SM2/SM3/SM4, the classical public-key names and
the remaining PQC families — and `test/legacy-recall.test.cjs` asserts that
every rule resolves to both a metadata entry and a hierarchy entry. The
parameter values are read out of each rule's own capture group, so adding a
regex without a dictionary entry fails the gate instead of quietly weakening
the output.

### Fixed: `npm test` executed the fixtures instead of scanning them

`node --test` treats every file under `test/` as a test file, so
`test/fixtures/legacy/*.cjs` were run rather than scanned and threw on their
CBC initialization vectors. The fixtures a test needs to *scan* now live in
`fixtures/legacy/`, outside the directory the runner walks, and `npm test`
stays a plain `node --test`.

### Note: single-value algorithms keep a 0.7 source confidence

Source confidence is `params !== null ? 0.9 : 0.7`. MD5, RSA, DES and
friends have no parameter family, so they are dictionary entries with
`params: null` and stay at 0.7. That is the current model, not a
regression: 0.3.0 will decide whether such names deserve a non-null
marker or a separate rule.

## 0.2.8 — 2026-11-15

### Fixed: `exit 1` was unreachable for BOMs this tool produced

`classifyRisk()` decided how loud a new algorithm should be by reading
`cryptoProperties.assetType`. `cbom-scan` writes `"algorithm"` for every
component, that word matches no branch, and so every added algorithm fell
through to `warning`. `info` — and with it `exit 1` — could not be produced from
a CBOM this tool wrote itself (issue #183).

A gate written as "`1` passes, `2` blocks" therefore blocked the case it was
meant to allow: adopting a *new safe* algorithm looked identical to adopting a
weak one.

Grading now follows the algorithm, in this order:

1. `quantumSecurity:level = vulnerable` → `critical` (unchanged shortcut)
2. `quantumSecurity:level = weak` → `warning`
3. `algorithmProperties.primitive` — `kem`, `signature`, `hash`, `xof`,
   `block-cipher`, `aead`, `stream-cipher` → `info`; `key-agree`, `key-derive`,
   `key-wrap`, `other` → `warning`
4. fall back to `assetType`, then to the component name
5. anything unrecognised stays `warning`

`pke` is deliberately *not* an `info` primitive: RSA and ML-KEM-768 share it, and
the word alone cannot tell a safe addition from a vulnerable one. `vulnerable`
still short-circuits before any of this, so RSA cannot be graded quiet.

Tests: `test/classify-risk.test.cjs` (8 cases) covers each branch, including the
regression that `vulnerable` keeps winning over an `info`-looking primitive.

## 0.2.7 — 2026-11-11


### Breaking change: an invalid `--dir` is now an error

`cbom-scan --dir <path>` used to print an empty BOM and exit `0` when the path
did not exist or was not a directory. A pipeline reads an empty BOM as "this
tree contains no cryptography", so a typo in a path produced a clean, green
result — the exact false negative this tool exists to prevent.

It now exits `2` and writes `--dir not found` (or `not a directory`) to stderr.
Callers that relied on the old behaviour must either fix the path or treat `2`
as "the scan did not happen", not as "nothing found".

```diff
-  # exit 0, components: []
-  npx cbom-tools scan --dir ./typo-path --out cbom.json
+  # exit 2, stderr: --dir not found: ./typo-path
+  npx cbom-tools scan --dir ./typo-path --out cbom.json
```

### Added

- Names assembled out of literals are resolved before matching: adjacent
  concatenation (`'sha' + '256'`), array joins (`['ml','-kem'].join('')`),
  template interpolation (`` `ml-kem-${'768'}` ``), `Buffer.from(..., 'base64')`,
  `atob(...)`, and `\xNN` / `\uNNNN` escapes. Previously all of these were
  invisible, and an invisible algorithm still produces a clean-looking BOM.
- Receiver-agnostic patterns, so `createHash('sha-256')` and
  `createCipheriv('aes-256-gcm', ...)` are caught without hard-coding the API
  object name.
- Test suite: 83 → 122 tests. Ten evasion fixtures (one per hiding technique),
  one explicit negative control for names computed at runtime (asserted **not**
  detected — a static scan cannot see them, and the test says so), CLI
  dispatcher coverage for `cli.cjs`, and fault-tolerance cases.
- Coverage gate in CI: `npm run test:coverage` fails below 90% lines,
  90% functions, 80% branches. Measured: **96.5% lines, 97.4% functions,
  86.6% branches**.

### Changed

- Files larger than 8 MB are skipped with a warning instead of being read into
  memory.
- Unreadable files, unreadable directories and an unparsable `package.json`
  now warn on stderr and let the scan continue; previously the first two could
  abort the walk and the third threw.
- The literal resolver is a hand-written single-pass scanner rather than a set
  of regexes over raw source, so adversarial input cannot trigger backtracking.

### Fixed

- `cbom-diff --format markdown` printed `undefined` for a property absent on
  one side; it now prints `<absent>`.
