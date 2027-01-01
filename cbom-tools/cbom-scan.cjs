#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// cbom-scan.cjs — scan a directory tree for cryptographic assets,
// emit a CycloneDX 1.6 or 1.7 CBOM with provenance-aware merge policy.

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('node:crypto');

const { HIERARCHY, lookup: algoLookup } = require('./algorithm-hierarchy.cjs');
const { collectRegistrySites, registrySize, CURVE_CANON } = require('./registry-identifiers.cjs');

const ALGO_META = JSON.parse(fs.readFileSync(path.join(__dirname, 'algo-metadata.json'), 'utf-8'));
const PKG = JSON.parse(fs.readFileSync(path.join(__dirname, 'package.json'), 'utf-8'));

const NAME_ALIASES = {
  'ML-KEM-768': 'ML-KEM',
  'ML-KEM-512': 'ML-KEM',
  'ML-KEM-1024': 'ML-KEM',
  'ML-DSA': 'ML-DSA/fml-dsa',
  'ML-DSA-44': 'ML-DSA/fml-dsa',
  'ML-DSA-65': 'ML-DSA/fml-dsa',
  'ML-DSA-87': 'ML-DSA/fml-dsa',
  'Keccak-256': 'Keccak',
};

function lookupMeta(name) {
  if (ALGO_META[name]) return ALGO_META[name];
  const alias = NAME_ALIASES[name];
  if (alias && ALGO_META[alias]) return ALGO_META[alias];
  // Parameterised names inherit the family's metadata. Keccak-224 and
  // Camellia-256 have no entry of their own, and used to ship with no
  // primitive and no quantum level at all (issue #186).
  const family = name.replace(/-(?:[a-z]*\d+|\d+[a-z]*)$/i, '');
  if (family !== name && ALGO_META[family]) return ALGO_META[family];
  const h = HIERARCHY[name];
  if (h && ALGO_META[h.family]) return ALGO_META[h.family];
  return null;
}

// Package-level rules declare algorithm availability without
// source-level call sites. A component may exist with zero
// occurrences — this is informational, not a scan miss.
// See Issue #55 for the granularity decision.
const DEFAULT_RULES = {
  packages: {
    // Multi-parameter packages → family-level inference per José Q2 ruling
    '@noble/post-quantum': ['ML-DSA', 'ML-KEM', 'SLH-DSA'],
    // @noble/hashes is multi-family — conservative: single-family inference
    '@noble/hashes': ['Keccak'],
    // Genuinely single-target packages → specific inference
    'keccak256': ['Keccak-256'],
    // Existing entries (unchanged)
    'sm-crypto': ['SM2', 'SM3', 'SM4'],
    'sm2-crypto': ['SM2'],
    jsbn: ['RSA'],
    '@fibemate/sm2-crypto': ['SM2'],
    '@fibemate/keccak': ['Keccak-256', 'SHA3-256'],
  },
  sourcePatterns: [
    // ── PQC specific (run first; dedup clears generic for same pos) ──
    { re: /\bml[-_]?dsa[-_]?44\b/gi, algs: ['ML-DSA-44'] },
    { re: /\bml[-_]?dsa[-_]?65\b/gi, algs: ['ML-DSA-65'] },
    { re: /\bml[-_]?dsa[-_]?87\b/gi, algs: ['ML-DSA-87'] },
    { re: /\bml[-_]?kem[-_]?512\b/gi, algs: ['ML-KEM-512'] },
    { re: /\bml[-_]?kem[-_]?768\b/gi, algs: ['ML-KEM-768'] },
    { re: /\bml[-_]?kem[-_]?1024\b/gi, algs: ['ML-KEM-1024'] },
    { re: /\bkeccak[-_]?224\b/gi, algs: ['Keccak-224'] },
    { re: /\bkeccak[-_]?256\b/gi, algs: ['Keccak-256'] },
    { re: /\bkeccak[-_]?384\b/gi, algs: ['Keccak-384'] },
    { re: /\bkeccak[-_]?512\b/gi, algs: ['Keccak-512'] },
    // ── PQC generic (dedup removes overlap with specific above) ──
    { re: /\bml[-_]?kem\b/gi, algs: ['ML-KEM'] },
    { re: /\bml[-_]?dsa\b/gi, algs: ['ML-DSA'] },
    { re: /\bslh[-_]?dsa\b/gi, algs: ['SLH-DSA'] },
    { re: /\bkeccak\b/gi, algs: ['Keccak'] },
    // ── SM / legacy ──
    { re: /require\(['"]sm-crypto['"]\)/g, algs: ['SM2', 'SM3', 'SM4'] },
    { re: /noble.*post-?quantum/gi, algs: ['ML-KEM', 'ML-DSA'] },
    { re: /crypto\.createHash\(['"]sha3-(\d+)['"]\)/g, algs: ['SHA3-$1'] },
    { re: /crypto\.createHash\(['"]sha-?256['"]\)/g, algs: ['SHA-256'] },
    { re: /crypto\.createHash\(['"]sha-?512['"]\)/g, algs: ['SHA-512'] },
    { re: /\bsm2\b/gi, algs: ['SM2'] },
    { re: /\bsm3\b/gi, algs: ['SM3'] },
    { re: /\bsm4\b/gi, algs: ['SM4'] },
    // ── C/C++ (monocypher) ──
    { re: /\bcrypto_lock\b/g, algs: ['ChaCha20-Poly1305'] },
    { re: /\bcrypto_unlock\b/g, algs: ['ChaCha20-Poly1305'] },
    { re: /\bcrypto_x25519/g, algs: ['X25519'] },
    { re: /\bcrypto_sign/g, algs: ['EdDSA-Ed25519'] },
    { re: /\bcrypto_check\b/g, algs: ['EdDSA-Ed25519'] },
    { re: /\bcrypto_blake2b/g, algs: ['Blake2b'] },
    { re: /\bcrypto_argon2i\b/g, algs: ['Argon2i'] },
    { re: /\bcrypto_key_exchange\b/g, algs: ['X25519'] },
    // ── C/C++ (mbedtls) ──
    { re: /\bmbedtls_sha256/g, algs: ['SHA-256'] },
    { re: /\bmbedtls_sha512/g, algs: ['SHA-512'] },
    { re: /\bmbedtls_aes/g, algs: ['AES'] },
    { re: /\bmbedtls_gcm/g, algs: ['AES-GCM'] },
    { re: /\bmbedtls_ecdh/g, algs: ['ECDH'] },
    { re: /\bmbedtls_rsa/g, algs: ['RSA'] },
    // ── Python hashlib ──
    // An import is not a usage: `import hashlib` says nothing about which
    // digest is used. Only the call sites below count (see #215).
    { re: /hashlib\.sha256\(/g, algs: ['SHA-256'] },
    { re: /hashlib\.new\(\s*["']sha256["']/gi, algs: ['SHA-256'] },
    // ── Receiver-agnostic call sites ──────────────────────────────
    // `crypto.createHash('sha-256')` above only sees the literal receiver.
    // A destructured import (`const { createHash: h } = require('crypto')`)
    // or a wrapper object (`c.createHash(...)`) hides the receiver, so the
    // same argument is matched without naming the object.
    { re: /\.createHash\(\s*['"]sha-?256['"]/g, algs: ['SHA-256'] },
    { re: /\.createHash\(\s*['"]sha-?512['"]/g, algs: ['SHA-512'] },
    // `.createCipheriv(...)` is read by collectCipherCallSites(), not by a
    // regex: see "Call-site arguments" below. A bounded quantifier would
    // only hide the backtracking from the scanner instead of removing it.
    // ── Bare algorithm identifiers ────────────────────────────────
    // Names that appear as data (config, CLI flag, registry key) rather
    // than as part of a known function name.
    { re: /\baes[-_]?(?:128|192|256)[-_]?gcm\b/gi, algs: ['AES-GCM'] },
    // Classic block-cipher modes. Key size is collapsed for the same reason as
    // GCM: algo-metadata.json has one AES entry, not one per key size. Without
    // these five, a codebase that encrypts with aes-256-cbc produced a CBOM
    // that read as "no AES here" -- the same false-clean failure mode as a
    // silently bad --dir, and the one the GCM-only call-site filter had.
    { re: /\baes[-_]?(?:128|192|256)[-_]?cbc\b/gi, algs: ['AES-CBC'] },
    { re: /\baes[-_]?(?:128|192|256)[-_]?ctr\b/gi, algs: ['AES-CTR'] },
    { re: /\baes[-_]?(?:128|192|256)[-_]?cfb\b/gi, algs: ['AES-CFB'] },
    { re: /\baes[-_]?(?:128|192|256)[-_]?ofb\b/gi, algs: ['AES-OFB'] },
    { re: /\baes[-_]?(?:128|192|256)[-_]?ecb\b/gi, algs: ['AES-ECB'] },
    // The canonical spelling without a key size. `AES-CBC` is what JDK
    // policies, config files and CBOM exporters write; the five rules above
    // all require the key size, so a config that states exactly the
    // algorithm name was invisible. The mode decides the component name, so
    // the spelling in the file does not leak into it (canonicalModeName).
    { re: /\bAES[-_](CBC|CTR|CFB|OFB|ECB|GCM)\b/gi, algs: ['AES-$1'] },
    // SM4 mode names, including the JCE-style `SM4/CBC` that appears in
    // policy files as well as in Java source.
    { re: /\bSM4[-_/](CBC|CTR|CFB|OFB|ECB|GCM)\b/gi, algs: ['SM4-$1'] },
    // PyCryptodome spells the mode as a constant on the module:
    // `AES.new(key, AES.MODE_CBC, iv)`. The family prefix is what keeps
    // `DES.MODE_CBC` from being reported as AES.
    { re: /\bAES\s*\.\s*MODE_(CBC|CTR|CFB|OFB|GCM|ECB)\b/g, algs: ['AES-$1'] },
    { re: /\bchacha20[-_]?poly1305\b/gi, algs: ['ChaCha20-Poly1305'] },
    // XSalsa20 is the NaCl/libsodium stream cipher. A file that encrypts with
    // XSalsa20-Poly1305 used to report only the MAC half, which reads
    // downstream as "no stream cipher here" -- the same false-clean shape as
    // the X25519/family case (#303).
    // The lookbehind matches the whole identifier (#315): a bare `\bxsalsa20\b`
    // cannot cross into `xsalsa20Encrypt` or `xsalsa20_poly1305_open`, while
    // `myxsalsa20Wrapper` / `sha256xsalsa20mix` / `my_xsalsa20Wrapper` stay
    // uncounted because the stem is preceded by a letter, digit or underscore.
    { re: /(?<![A-Za-z0-9_])xsalsa20[_A-Za-z0-9]*\b/gi, algs: ['XSalsa20'] },
    { re: /\bed25519\b/gi, algs: ['EdDSA-Ed25519'] },
    { re: /\bx25519\b/gi, algs: ['X25519'] },
    // Node's documented key-agreement constructor. `\becdh\b` cannot see it:
    // the letters are preceded by a word character (createECDH), so without
    // this rule the only ECDH evidence in such a file is the variable name,
    // which the binding rule suppresses on purpose (ShorList SL-1154).
    { re: /\bcreateECDH\b/g, algs: ['ECDH'] },
    { re: /\becdh\b/gi, algs: ['ECDH'] },
    { re: /\brsa\b/gi, algs: ['RSA'] },
    { re: /\bsha-?256\b/gi, algs: ['SHA-256'] },
    { re: /\bsha-?512\b/gi, algs: ['SHA-512'] },

    // ── Legacy / classical (issue #186) ───────────────────────────
    // A CBOM that omits md5/3des/dsa reads downstream as "no such crypto
    // here" — the same false-clean failure mode as a silently bad --dir.
    { re: /\.createHash\(\s*['"]md5['"]/gi, algs: ['MD5'] },
    { re: /\bmd5\b/gi, algs: ['MD5'] },
    { re: /\.createHash\(\s*['"]sha-?1['"]/gi, algs: ['SHA-1'] },
    { re: /\bsha-?1\b/gi, algs: ['SHA-1'] },
    { re: /\bsha-?224\b/gi, algs: ['SHA-224'] },
    { re: /\bdes-ede3?\b/gi, algs: ['3DES'] },
    { re: /\b(?:3des|des3)\b/gi, algs: ['3DES'] },
    { re: /\bdes-(?:cbc|ecb|cfb|ofb)\b/gi, algs: ['DES'] },
    { re: /\bbf-(?:cbc|ecb|cfb|ofb)\b/gi, algs: ['Blowfish'] },
    { re: /\bblowfish\b/gi, algs: ['Blowfish'] },
    { re: /\bcamellia[-_]?(128|192|256)\b/gi, algs: ['Camellia-$1'] },
    { re: /\bcamellia\b/gi, algs: ['Camellia'] },
    { re: /\baria[-_]?(128|192|256)\b/gi, algs: ['ARIA-$1'] },
    { re: /\baria\b/gi, algs: ['ARIA'] },
    { re: /(?<!chacha20-)poly1305\b/gi, algs: ['Poly1305'] },
    // HKDF appears as `hkdf`, `HKDF-SHA256`, and as `crypto.hkdfSync`.
    // `\bhkdf\b` cannot see `hkdfSync` (the `S` is a word character), and a
    // file's own `hkdfExtract` / `hkdfExpand` is the same shape: the HKDF
    // implementation an ML-KEM or TLS file writes for itself. Those were the
    // three files in #307 that reported no HKDF at all, so the whole
    // identifier is matched instead of the bare stem. The lookbehind also
    // rejects `_` before the stem (matching the XSalsa20 lookbehind #315), so
    // `myhkdfExtract`, `sha256hkdf` and `my_hkdfX` stay uncounted. `hkdf` is
    // not an English word, so no parameter context is needed (#303).
    { re: /(?<![A-Za-z0-9_])hkdf[_A-Za-z0-9]*\b/gi, algs: ['HKDF'] },
    { re: /\bblake2b(256|384|512)\b/gi, algs: ['Blake2b-$1'] },
    { re: /\bblake2b\b/gi, algs: ['Blake2b'] },
    { re: /\bblake2s256\b/gi, algs: ['Blake2s-256'] },
    { re: /\bblake2s\b/gi, algs: ['Blake2s'] },
    { re: /(?<![-\w])dsa\b/gi, algs: ['DSA'] },
    // OpenSSL's DSA API: `DSA_sign(...)` has no word boundary after `dsa`
    // (the underscore is a word character), so the rule above cannot see the
    // call that actually matters. `DSA_generate_parameters_ex` is the same
    // shape and a real use (#308). Matched by call shape instead.
    { re: /\bdsa_(?:sign|verify|do_sign|do_verify|generate_parameters_ex)\s*\(/gi, algs: ['DSA'] },
    { re: /\becdsa\b/gi, algs: ['ECDSA'] },
    { re: /\bed448\b/gi, algs: ['EdDSA-Ed448'] },
    { re: /\beddsa\b/gi, algs: ['EdDSA'] },
    { re: /\bx448\b/gi, algs: ['X448'] },

    // ── PQC families beyond ML-KEM / ML-DSA / SLH-DSA ─────────────
    // `cross`, `bike` and `mayo` require a parameter context: the bare
    // words are ordinary English and would turn comments into components.
    { re: /\bkyber[-_]?(512|768|1024)\b/gi, algs: ['Kyber-$1'] },
    { re: /\bkyber\b/gi, algs: ['Kyber'] },
    { re: /\bdilithium[-_]?(2|3|5)\b/gi, algs: ['Dilithium-$1'] },
    { re: /\bdilithium\b/gi, algs: ['Dilithium'] },
    { re: /\bfalcon[-_]?(512|1024)\b/gi, algs: ['Falcon-$1'] },
    { re: /\bfalcon\b/gi, algs: ['Falcon'] },
    { re: /\bsphincs\+?/gi, algs: ['SLH-DSA'] },
    { re: /\bhqc[-_]?(128|192|256)\b/gi, algs: ['HQC-$1'] },
    { re: /\bhqc\b/gi, algs: ['HQC'] },
    { re: /\bbike[-_]?(l1|l3|l5|128|192|256)\b/gi, algs: ['BIKE-$1'] },
    { re: /\bmceliece\b/gi, algs: ['Classic-McEliece'] },
    { re: /\bfrodo[-_]?kem\b|\bfrodokem\b/gi, algs: ['FrodoKEM'] },
    { re: /\bntru[-_]?prime\b/gi, algs: ['NTRU-Prime'] },
    { re: /\bntru\b/gi, algs: ['NTRU'] },
    { re: /\bmayo[-_]?(1|2|3|5)\b/gi, algs: ['MAYO-$1'] },
    { re: /\bcross[-_]?(?:rsdp|rsdpg|sdp|sl)[-_]?(?:128|192|256)?\b/gi, algs: ['CROSS'] },
    { re: /\bsqisign\b/gi, algs: ['SQIsign'] },
    { re: /\bsnova\b/gi, algs: ['SNOVA'] },
    { re: /\bsdith\b/gi, algs: ['SDitH'] },
    { re: /\bmqom\b/gi, algs: ['MQOM'] },
    { re: /\bqruov\b/gi, algs: ['QR-UOV'] },
    { re: /\buov\b/gi, algs: ['UOV'] },

    // ── Compact identifiers (issue #186, follow-up) ──────────────────
    // liboqs and PQClean glue the family name to its parameter set with an
    // underscore or nothing at all: `OQS_KEM_alg_frodokem_640_aes`,
    // `pqclean_mceliece348864_clean`, `OQS_KEM_alg_ntruprime_sntrup761`.
    // `\b` cannot match those: `_` and digits are word characters, so the
    // patterns above saw the canonical spelling (`FrodoKEM-640-AES`) and
    // missed the identifier a vendored implementation directory actually
    // contains. The separator is part of the match and a hyphen is excluded,
    // so the canonical form is left to the rules above instead of producing
    // a second occurrence on the same line.
    { re: /(?:^|[^A-Za-z0-9-])frodokem_?\d/gi, algs: ['FrodoKEM'] },
    { re: /(?:^|[^A-Za-z0-9-])mceliece_?\d/gi, algs: ['Classic-McEliece'] },
    { re: /(?:^|[^A-Za-z0-9-])ntru(?:hps|hrss)_?\d/gi, algs: ['NTRU'] },
    { re: /(?:^|[^A-Za-z0-9-])ntruprime_?\d/gi, algs: ['NTRU-Prime'] },
    { re: /(?:^|[^A-Za-z0-9-])ntrulpr_?\d/gi, algs: ['NTRU-Prime'] },
    { re: /(?:^|[^A-Za-z0-9-])sntrup_?\d/gi, algs: ['NTRU-Prime'] },
  ],
};

const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'coverage', '.git', '.cache', 'target']);
// Extensions that hold crypto call sites or crypto *names as data*.
//
// The first version stopped at the JavaScript/TypeScript/C/Python set that
// the fibemate tree happens to use. A red test on five ordinary spellings of
// AES-CBC found that four were invisible, and two of those were invisible for
// a reason that had nothing to do with the mode: the file was not scanned at
// all. `Cipher.getInstance("AES/CBC/PKCS5Padding")` in a .java file and
// `cipher: AES_CBC` in a .yaml policy are the same evidence as
// `createCipheriv("aes-256-cbc")`; refusing to open the file is a recall bug
// that looks like a clean result.
const SCAN_EXT = /\.(cjs|mjs|js|ts|tsx|jsx|cpp|c|cc|cxx|h|hh|hpp|py|java|go|kt|kts|cs|rs|swift|rb|php|sh|bash|yaml|yml|json|toml)$/;

// Lockfiles are checksum ledgers, not code. `"integrity": "sha512-…"` is a
// digest of a tarball, not a use of SHA-512, and a lockfile scanned as source
// reports every dependency hash as an algorithm. Matched by exact name so a
// real config file that happens to live next to one is still scanned.
const SKIP_FILE_NAMES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml',
  'bun.lockb', 'composer.lock', 'cargo.lock', 'poetry.lock', 'pipfile.lock',
  'gemfile.lock', 'go.sum', 'packages.lock.json', 'mix.lock', 'flake.lock',
]);

// Dependency manifests are read by the manifest pass (see
// analyzeManifests). Reading them again as source turns "this project
// depends on a package called X" into "this project uses X", which is the
// one distinction the merge policy is built on. Only npm manifests are
// analysed today; the others are listed so that widening this scan set did
// not silently invent a second, weaker source of evidence for them.
const MANIFEST_NAMES = new Set([
  'package.json', 'composer.json', 'pyproject.toml', 'cargo.toml',
  'go.mod', 'pom.xml', 'build.gradle', 'build.gradle.kts',
]);
const MAX_OCC_PER_ALGO = 50;
// A single generated bundle or vendored blob can be hundreds of megabytes.
// Reading it whole buys nothing — the scan is textual and the file is not
// hand-written crypto — so the scanner skips it and says so on stderr.
const MAX_FILE_BYTES = 8 * 1024 * 1024;

function warn(message) {
  console.error('cbom-scan: warning: ' + message);
}

// ── Literal resolution ──────────────────────────────────────────────
//
// A name that is assembled at compile time is still a name. This pass
// recovers the common assembly forms so the regexes above can see them:
//
//   'sha' + '256'                    adjacent literal concatenation
//   ['sh', 'a256'].join('')          array join
//   `ml-kem-${'768'}`                template with literal interpolation
//   Buffer.from('bWwt...', 'base64') base64 payload
//   '\x73\x68\x61\x32\x35\x36'       escaped bytes
//
// It is deliberately syntactic. A name computed from a variable, an
// environment variable, or a network response is NOT recovered — see
// README "What a static scan cannot see". Claiming otherwise would be the
// exact false assurance this tool exists to prevent.

// ── Call-site arguments ─────────────────────────────────────────────
//
// `.createCipheriv('aes-256-gcm', key, iv)` names its algorithm in the
// first argument, and the receiver is irrelevant: a wrapper object
// (`c.createCipheriv`) or a destructured import hides the object name.
// So the argument is read at the call site, by walking characters — not by
// a regex. There is no quantifier to backtrack over: an unterminated
// literal simply ends the walk for that call site, in linear time.
//
// Known limit, stated rather than papered over: if the first argument is a
// variable (`createCipheriv(ALGO, …)`), nothing is reported. That is the
// same boundary as the rest of this static pass.

const CIPHER_CALL = '.createCipheriv(';

// AES cipher names are a (key size, mode) pair. The key size is dropped
// because algo-metadata.json has a single AES entry; the mode is kept in the
// component name because that is what the existing AES-GCM component does.
// A name outside this table stays unreported: guessing a mode from a name we
// do not recognise would be worse than reporting nothing.
const AES_CIPHER_MODES = new Map([
  ['gcm', 'AES-GCM'],
  ['cbc', 'AES-CBC'],
  ['ctr', 'AES-CTR'],
  ['cfb', 'AES-CFB'],
  ['ofb', 'AES-OFB'],
  ['ecb', 'AES-ECB'],
]);

// Separators are optional so that `aes256cbc` resolves the same way as the
// bare-identifier rules above.
const AES_CIPHER_RE = /^aes[-_]?(?:128|192|256)[-_]?(gcm|cbc|ctr|cfb|ofb|ecb)$/;

function aesComponentFor(name) {
  const m = AES_CIPHER_RE.exec(name);
  return m ? AES_CIPHER_MODES.get(m[1]) : null;
}

// A mode written in lower case ("AES_CBC" in a policy file) names the same
// component as the canonical form. Only the trailing mode token is
// normalised: the rest of the name stays as found, because `Camellia-128`
// and `Camellia` are different names on purpose.
const TRAILING_MODE = /^(.*)-(cbc|ctr|cfb|ofb|ecb|gcm)$/i;

function canonicalModeName(name) {
  const m = TRAILING_MODE.exec(name);
  return m ? m[1] + "-" + m[2].toUpperCase() : name;
}

// The language a project implements an algorithm in is a property of the hit,
// not of the algorithm. `algo-metadata.json` can only record where the
// reference implementation lives (AES-GCM carries `c`), so emitting it
// verbatim labelled a JavaScript call site as C. Derive the value from the
// files the occurrences came from; the metadata value stays as the fallback
// for a hit that is only known from a dependency manifest.
const LANGUAGES_BY_EXT = new Map([
  ['.js', 'javascript'],
  ['.cjs', 'javascript'],
  ['.mjs', 'javascript'],
  ['.jsx', 'javascript'],
  ['.ts', 'typescript'],
  ['.tsx', 'typescript'],
  ['.py', 'python'],
  ['.c', 'c'],
  ['.h', 'c'],
  ['.cpp', 'cpp'],
  ['.hpp', 'cpp'],
  ['.cc', 'cpp'],
  ['.cxx', 'cpp'],
  ['.hh', 'cpp'],
  ['.java', 'java'],
  ['.go', 'go'],
  ['.kt', 'kotlin'],
  ['.kts', 'kotlin'],
  ['.cs', 'csharp'],
  ['.rs', 'rust'],
  ['.swift', 'swift'],
  ['.rb', 'ruby'],
  ['.php', 'php'],
  ['.sh', 'shell'],
  ['.bash', 'shell'],
]);

// Data files can name an algorithm ("cipher: AES_CBC") without being an
// implementation of it. They are scanned, but they do not answer "which
// language implements this", so they are not in the map above and an
// occurrence that only lives in one of them reports no language at all.
const DATA_EXT = new Set(['.yaml', '.yml', '.json', '.toml']);

/**
 * Languages implied by the extension of every source occurrence.
 * @param {Array<{location?:string}>} occurrences
 * @returns {string[]} sorted; empty when no occurrence has a known extension
 */
function extOf(location) {
  const p = typeof location === 'string' ? location : '';
  const dot = p.lastIndexOf('.');
  return dot < 0 ? '' : p.slice(dot).toLowerCase();
}

function languagesFromOccurrences(occurrences) {
  const langs = new Set();
  for (const o of occurrences) {
    const location = o && typeof o.location === 'string' ? o.location : '';
    const dot = location.lastIndexOf('.');
    if (dot < 0) continue;
    const lang = LANGUAGES_BY_EXT.get(location.slice(dot).toLowerCase());
    if (lang) langs.add(lang);
  }
  return [...langs].sort();
}

function collectCipherCallSites(content) {
  const out = [];
  let from = 0;
  for (;;) {
    const at = content.indexOf(CIPHER_CALL, from);
    if (at === -1) break;
    from = at + CIPHER_CALL.length;
    let i = from;
    while (i < content.length) {
      const ch = content[i];
      if (ch !== ' ' && ch !== '\t' && ch !== '\n' && ch !== '\r') break;
      i++;
    }
    if (i >= content.length) break;
    const quote = content[i];
    if (quote !== '"' && quote !== "'" && quote !== '`') continue;
    const lit = readQuoted(content, i);
    if (!lit) continue;
    const name = decodeEscapes(lit.value).toLowerCase();
    const algorithm = aesComponentFor(name);
    if (!algorithm) continue;
    out.push({ text: name, algorithm, line: lineAt(content, at), index: at });
  }
  return out;
}

// ── JCE getInstance() calls ─────────────────────────────────────────
//
// Java names an algorithm in the first string argument of getInstance().
// The same call shape covers six JCA/JCE families:
//
//   Cipher.getInstance("AES/CBC/PKCS5Padding")
//   MessageDigest.getInstance("SHA-256")
//   KeyPairGenerator.getInstance("RSA")
//   Signature.getInstance("SHA256withRSA")
//   KeyGenerator.getInstance("AES")
//   Mac.getInstance("HmacSHA256")
//
// Only names that map to an existing algo-metadata.json entry are emitted.
// Unknown names are skipped rather than guessed. Mac is parsed like the
// other families, but the metadata has no HMAC entry today, so HmacSHA256
// is dropped (issue #216).
const JCE_GETINSTANCE = 'getInstance(';
const JCE_RECEIVER = /(?<![A-Za-z0-9_$])(Cipher|MessageDigest|KeyPairGenerator|Signature|KeyGenerator|Mac)\s*\.\s*$/;
const JCE_BLOCK_FAMILIES = new Map([
  ['AES', 'AES'],
  ['SM4', 'SM4'],
]);
const CIPHER_MODES = new Set(['CBC', 'CTR', 'CFB', 'OFB', 'ECB', 'GCM']);
const JCE_CIPHER_NAMES = new Map([
  ['DES', 'DES'],
  ['DESEDE', '3DES'],
  ['TRIPLEDES', '3DES'],
  ['RSA', 'RSA'],
  ['BLOWFISH', 'Blowfish'],
  ['CAMELLIA', 'Camellia'],
  ['ARIA', 'ARIA'],
  ['CHACHA20-POLY1305', 'ChaCha20-Poly1305'],
]);
const JCE_DIGESTS = new Map([
  ['MD5', 'MD5'],
  ['SHA1', 'SHA-1'],
  ['SHA-1', 'SHA-1'],
  ['SHA224', 'SHA-224'],
  ['SHA-224', 'SHA-224'],
  ['SHA256', 'SHA-256'],
  ['SHA-256', 'SHA-256'],
  ['SHA384', 'SHA-384'],
  ['SHA-384', 'SHA-384'],
  ['SHA512', 'SHA-512'],
  ['SHA-512', 'SHA-512'],
  ['SHA3-256', 'SHA3-256'],
  ['SHA3-512', 'SHA3-512'],
  ['SM3', 'SM3'],
]);
const JCE_KEYPAIR_GENERATORS = new Map([
  ['RSA', 'RSA'],
  ['DSA', 'DSA'],
  ['ED25519', 'EdDSA-Ed25519'],
  ['ED448', 'EdDSA-Ed448'],
  ['X25519', 'X25519'],
  ['X448', 'X448'],
]);
const JCE_SIGNATURE_KEYS = new Map([
  ['RSA', 'RSA'],
  ['ECDSA', 'ECDSA'],
  ['DSA', 'DSA'],
]);
const JCE_SIGNATURE_DIGESTS = new Set([
  'MD5', 'SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512', 'NONE',
]);
const JCE_KEY_GENERATORS = new Map([
  ['AES', 'AES'],
  ['DES', 'DES'],
  ['DESEDE', '3DES'],
  ['3DES', '3DES'],
  ['SM4', 'SM4'],
]);
// Recognised Mac transformations name HMAC, not the underlying digest.
// The metadata currently has no HMAC entry, so knownJceAlgorithm() drops
// these candidates instead of reporting SHA-256 or inventing a component.
const JCE_MACS = new Map([
  ['HMACMD5', 'HMAC-MD5'],
  ['HMACSHA1', 'HMAC-SHA1'],
  ['HMACSHA224', 'HMAC-SHA224'],
  ['HMACSHA256', 'HMAC-SHA256'],
  ['HMACSHA384', 'HMAC-SHA384'],
  ['HMACSHA512', 'HMAC-SHA512'],
]);

function normalizeJceName(name) {
  return name.trim().toUpperCase().replace(/\s+/g, '');
}

function knownJceAlgorithm(name) {
  if (!name) return null;
  if (Object.prototype.hasOwnProperty.call(ALGO_META, name)) return name;
  if (Object.prototype.hasOwnProperty.call(HIERARCHY, name)) return name;
  return null;
}

function jceCipherAlgorithm(raw) {
  const parts = raw.split('/');
  const family = normalizeJceName(parts[0]);
  if (!family) return null;
  const block = JCE_BLOCK_FAMILIES.get(family);
  if (block) {
    if (parts.length === 1) return block;
    const mode = normalizeJceName(parts[1]);
    return CIPHER_MODES.has(mode) ? block + '-' + mode : null;
  }
  return JCE_CIPHER_NAMES.get(family) || null;
}

function jceSignatureAlgorithm(raw) {
  const name = normalizeJceName(raw);
  if (name === 'ED25519') return 'EdDSA-Ed25519';
  if (name === 'ED448') return 'EdDSA-Ed448';
  if (name === 'RSASSA-PSS') return 'RSA';
  const m = /^([A-Z0-9-]+)WITH(RSA|ECDSA|DSA)$/.exec(name);
  if (!m) return null;
  const digest = m[1].replace(/-/g, '');
  if (!JCE_SIGNATURE_DIGESTS.has(digest)) return null;
  return JCE_SIGNATURE_KEYS.get(m[2]) || null;
}

function jceAlgorithmFor(family, raw) {
  let name = null;
  if (family === 'Cipher') name = jceCipherAlgorithm(raw);
  else if (family === 'MessageDigest') name = JCE_DIGESTS.get(normalizeJceName(raw)) || null;
  else if (family === 'KeyPairGenerator') name = JCE_KEYPAIR_GENERATORS.get(normalizeJceName(raw)) || null;
  else if (family === 'Signature') name = jceSignatureAlgorithm(raw);
  else if (family === 'KeyGenerator') name = JCE_KEY_GENERATORS.get(normalizeJceName(raw)) || null;
  else if (family === 'Mac') name = JCE_MACS.get(normalizeJceName(raw)) || null;
  return knownJceAlgorithm(name);
}

function collectJceCalls(content) {
  const out = [];
  let from = 0;
  for (;;) {
    const at = content.indexOf(JCE_GETINSTANCE, from);
    if (at === -1) break;
    from = at + JCE_GETINSTANCE.length;
    const receiver = JCE_RECEIVER.exec(content.slice(Math.max(0, at - 80), at));
    if (!receiver) continue;
    let i = from;
    while (i < content.length && /[ \t\r\n]/.test(content[i])) i++;
    const quote = content[i];
    if (quote !== '"' && quote !== "'") continue;
    const lit = readQuoted(content, i);
    if (!lit) continue;
    const raw = decodeEscapes(lit.value);
    const algorithm = jceAlgorithmFor(receiver[1], raw);
    if (!algorithm) continue;
    out.push({
      text: raw,
      algorithm,
      line: lineAt(content, at),
      index: at,
    });
  }
  return out;
}

// ── Go: block cipher and mode are separate calls ────────────────────
//
// `cipher.NewCBCEncrypter(block, iv)` names a mode but not the cipher;
// `aes.NewCipher(key)` names the cipher. Neither alone is a component. The
// pairing is done per file and only when the file names exactly one block
// cipher: guessing AES whenever a mode call appears is how a Go file that
// builds an SM4 or a DES block ends up reported as AES.
const GO_BLOCK_CIPHERS = [
  { re: /\baes\.NewCipher\b/, family: 'AES' },
  { re: /\bsm4\.NewCipher\b/, family: 'SM4' },
];
const GO_MODE_CALLS = [
  { re: /\bcipher\.NewCBC(?:Encrypter|Decrypter)\b/g, mode: 'CBC' },
  { re: /\bcipher\.NewCTR\b/g, mode: 'CTR' },
  { re: /\bcipher\.NewCFB(?:Encrypter|Decrypter)\b/g, mode: 'CFB' },
  { re: /\bcipher\.NewOFB\b/g, mode: 'OFB' },
  { re: /\bcipher\.NewGCM(?:WithNonceSize|WithTagSize)?\b/g, mode: 'GCM' },
];

function collectGoModeCalls(content) {
  const families = new Set();
  for (const b of GO_BLOCK_CIPHERS) if (b.re.test(content)) families.add(b.family);
  if (families.size !== 1) return [];
  const family = [...families][0];
  const out = [];
  for (const { re, mode } of GO_MODE_CALLS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(content)) !== null) {
      out.push({
        text: m[0],
        algorithm: family + '-' + mode,
        line: lineAt(content, m.index),
        index: m.index,
      });
    }
  }
  return out;
}

// ── Shell command lines ─────────────────────────────────────────────
//
// A shell script names its algorithm in an argument:
//
//   openssl enc -aes-256-cbc -pbkdf2 -in plain.txt
//   openssl dgst -sha256 -sign key.pem
//   gpg --cipher-algo AES256 --symmetric
//
// The bare-name rules miss these because the name is preceded by '-'; the
// call-site readers look for '('. Reading the argument of a recognised
// command is a different question from reading a library call, so it gets its
// own reader. It answers only for the commands below: an unknown command
// keeps producing no evidence, which is the honest result.
const SHELL_HASH_ARG = new Map([
  ['-sha1', 'SHA-1'], ['-sha224', 'SHA-224'], ['-sha256', 'SHA-256'],
  ['-sha384', 'SHA-384'], ['-sha512', 'SHA-512'], ['-sm3', 'SM3'],
]);
const GPG_CIPHER_ARG = new Map([
  ['aes', 'AES'], ['aes128', 'AES'], ['aes192', 'AES'], ['aes256', 'AES'],
]);
const GPG_DIGEST_ARG = new Map([
  ['sha1', 'SHA-1'], ['sha224', 'SHA-224'], ['sha256', 'SHA-256'],
  ['sha384', 'SHA-384'], ['sha512', 'SHA-512'], ['sm3', 'SM3'],
]);

function shellCipherName(token) {
  const t = token.slice(1);
  const aes = aesComponentFor(t);
  if (aes) return aes;
  const sm4 = /^sm4(?:[-_]?(gcm|cbc|ctr|cfb|ofb|ecb))?$/i.exec(t);
  if (sm4) return sm4[1] ? 'SM4-' + sm4[1].toUpperCase() : 'SM4';
  if (/^chacha20(?:[-_]poly1305)?$/i.test(t)) return 'ChaCha20-Poly1305';
  if (/^camellia/i.test(t)) return 'Camellia';
  return null;
}

// A shell simple command: the text between control operators, with quotes
// respected so a separator inside a string does not split the segment.
function shellSegments(content) {
  const segs = [];
  let start = 0;
  let quote = null;
  const push = (end) => { if (end > start) segs.push([start, end]); };
  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (quote) {
      if (ch === '\\' && quote === '"') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '\n' || ch === ';' || ch === '|' || ch === '&'
      || ch === '(' || ch === ')' || ch === '{' || ch === '}') {
      push(i);
      start = i + 1;
    }
  }
  push(content.length);
  return segs;
}

function inRanges(ranges, at) {
  for (const r of ranges) {
    if (at >= r.start && at < r.end) return true;
  }
  return false;
}

// Where a shell prints text instead of running a command.
// Two scopes, both narrower than a line:
//   cmd    -- the whole echo/printf simple command, so an echo of an
//             openssl line is not read as an invocation, quoted or not;
//   quoted -- only the string arguments of echo/printf, so the name rules
//             do not treat printed text as evidence.
// A line is deliberately NOT the unit: printing a string and running a
// command can share a line (echo "backing up" | openssl enc ...), and a
// line-scoped guard would drop the real use.
function shellEchoScopes(content) {
  const cmd = [];
  const quoted = [];
  for (const [segStart, segEnd] of shellSegments(content)) {
    const head = content.slice(segStart, segEnd);
    const m = head.match(/^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*([^\s;|&(){}]+)/);
    if (!m) continue;
    const word = m[1].split('/').pop();
    if (word !== 'echo' && word !== 'printf') continue;
    cmd.push({ start: segStart, end: segEnd });
    let q = null;
    let qs = 0;
    for (let i = segStart; i < segEnd; i++) {
      const ch = content[i];
      if (q) {
        if (ch === '\\' && q === '"') { i++; continue; }
        if (ch === q) { quoted.push({ start: qs, end: i + 1 }); q = null; }
        continue;
      }
      if (ch === '"' || ch === "'") { q = ch; qs = i; }
    }
  }
  return { cmd, quoted };
}

function collectShellCommands(content) {
  const out = [];
  const re = /(?:^|[\s;&|()`])(openssl|gpg)\s+([^\n]*)/gm;
  let m;
  while ((m = re.exec(content)) !== null) {
    // m.index points at the boundary character (start of file, space, ';'),
    // not at the command: "#!/bin/sh\nopenssl..." matched at the newline.
    // Judge the line the command is on, not the line before it.
    const lead = m[0].indexOf(m[1]);
    const at = m.index + lead;
    const end = at + m[0].length - lead;
    // `echo openssl enc -aes-256-cbc` prints a command, it does not run one.
    // The shared LOG_CALL rule expects a call punctuation after the log
    // function (`echo(`), which a shell does not use, so the line is read
    // here instead of widening that rule for every language.
    // Whether this command is an argument to echo/printf, or sits inside a
    // string they print, is decided by shellEchoScopes in scanSource. Those
    // scopes are narrower than a line, so a real use after a pipe on the
    // same line still counts.
    const args = (m[2].match(/"[^"]*"|'[^']*'|\S+/g) || [])
      .map((a) => a.replace(/^["']|["']$/g, ''));
    if (m[1] === 'openssl') {
      const sub = args[0];
      if (sub === 'enc') {
        for (const a of args.slice(1)) {
          if (!a.startsWith('-')) continue;
          const name = shellCipherName(a);
          if (name) out.push({ algorithm: name, symbol: a, index: at, end });
        }
      } else if (sub === 'dgst') {
        for (const a of args.slice(1)) {
          const name = SHELL_HASH_ARG.get(a.toLowerCase());
          if (name) out.push({ algorithm: name, symbol: a, index: at, end });
        }
      }
    } else {
      for (let i = 0; i + 1 < args.length; i++) {
        const flag = args[i];
        const val = args[i + 1].toLowerCase();
        if (flag === '--cipher-algo' && GPG_CIPHER_ARG.has(val)) {
          out.push({ algorithm: GPG_CIPHER_ARG.get(val), symbol: args[i + 1], index: at, end });
        }
        if (flag === '--digest-algo' && GPG_DIGEST_ARG.has(val)) {
          out.push({ algorithm: GPG_DIGEST_ARG.get(val), symbol: args[i + 1], index: at, end });
        }
      }
    }
  }
  return out;
}

function decodeEscapes(text) {
  return text.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (m, seq) => {
    if (seq[0] === 'x' && seq.length === 3) return String.fromCharCode(parseInt(seq.slice(1), 16));
    if (seq[0] === 'u' && seq.length === 5) return String.fromCharCode(parseInt(seq.slice(1), 16));
    switch (seq) {
      case 'n': return '\n';
      case 't': return '\t';
      case 'r': return '\r';
      case '\\': return '\\';
      case "'": return "'";
      case '"': return '"';
      case '`': return '`';
      default: return seq;
    }
  });
}

function lineTextAt(content, line) {
  let n = 1;
  let i = 0;
  while (n < line) {
    const j = content.indexOf('\n', i);
    if (j < 0) return '';
    i = j + 1;
    n++;
  }
  const end = content.indexOf('\n', i);
  return content.slice(i, end < 0 ? content.length : end);
}

function lineAt(content, index) {
  return content.slice(0, index).split('\n').length;
}

/**
 * Recover algorithm names that are assembled out of literals.
 *
 * This walks the source once with an explicit escape state instead of running
 * regexes over raw file content: a quote-class with an optional escape branch
 * is polynomial on adversarial input (CodeQL says so, correctly), and a literal
 * scanner cannot backtrack at all.
 *
 * @returns {Array<{text: string, line: number}>}
 */
function readQuoted(content, start) {
  const quote = content[start];
  let i = start + 1;
  let raw = '';
  while (i < content.length) {
    const ch = content[i];
    if (ch === '\\') {
      if (i + 1 >= content.length) return null;
      raw += ch + content[i + 1];
      i += 2;
      continue;
    }
    if (ch === quote) return { value: raw, quote, start, end: i };
    if (quote !== '`' && ch === '\n') return null;
    raw += ch;
    i++;
  }
  return null;
}

function collectLiterals(content) {
  const lits = [];
  let i = 0;
  while (i < content.length) {
    const ch = content[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const lit = readQuoted(content, i);
      if (lit) {
        lits.push(lit);
        i = lit.end + 1;
        continue;
      }
    }
    i++;
  }
  return lits;
}

function lastNonSpace(content, before) {
  for (let i = before - 1; i >= 0; i--) {
    const ch = content[i];
    if (ch !== ' ' && ch !== '\t' && ch !== '\r' && ch !== '\n') return ch;
    if (before - i > 200) return null;
  }
  return null;
}

const BASE64_CHARS = new Set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=');

function looksLikeBase64(text) {
  if (text.length < 8 || text.length % 4 !== 0) return false;
  let padding = 0;
  for (const ch of text) {
    if (!BASE64_CHARS.has(ch)) return false;
    if (ch === '=') padding++;
    else if (padding > 0) return false;
  }
  return padding <= 2;
}

function deriveLiterals(content) {
  const out = [];
  const push = (text, index) => {
    const decoded = decodeEscapes(text);
    // Short names matter (`md5`, `aes`, `sha256`), so the floor is 3 — but a
    // literal with no letters at all cannot name an algorithm.
    if (decoded.trim().length >= 3 && /[a-z]/i.test(decoded)) out.push({ text: decoded, line: lineAt(content, index) });
  };

  const lits = collectLiterals(content);

  // 1. Adjacent literal concatenation, including across line breaks.
  //    'sha' + '256'  /  'ml-kem-' +\n  '768'
  for (let i = 0; i < lits.length; i++) {
    let text = lits[i].value;
    let j = i;
    while (j + 1 < lits.length && content.slice(lits[j].end + 1, lits[j + 1].start).trim() === '+') {
      text += lits[j + 1].value;
      j++;
    }
    if (j > i) push(text, lits[i].start);
  }

  // 2. Array of literals joined with an empty separator: ['ml','-kem'].join('')
  for (let i = 0; i + 1 < lits.length; i++) {
    let j = i;
    while (j + 1 < lits.length && content.slice(lits[j].end + 1, lits[j + 1].start).trim() === ',') j++;
    if (j === i) continue;
    if (lastNonSpace(content, lits[i].start) !== '[') continue;
    const tail = content.slice(lits[j].end + 1, lits[j].end + 64);
    if (!/^\s*\]\s*\.join\(\s*(['"`])\1\s*\)/.test(tail)) continue;
    push(lits.slice(i, j + 1).map((l) => l.value).join(''), lits[i].start);
  }

  // 3. Template literals whose only interpolation is a string literal:
  //    `ml-kem-${'768'}`
  for (const lit of lits) {
    if (lit.quote !== '`' || !lit.value.includes('${')) continue;
    let flat = '';
    let rest = lit.value;
    let unresolved = false;
    while (rest.length > 0) {
      const at = rest.indexOf('${');
      if (at === -1) { flat += rest; break; }
      flat += rest.slice(0, at);
      const close = rest.indexOf('}', at + 2);
      if (close === -1) { unresolved = true; break; }
      const inner = rest.slice(at + 2, close).trim();
      const sub = inner.startsWith('"') || inner.startsWith("'") ? readQuoted(inner, 0) : null;
      if (sub && sub.end === inner.length - 1) flat += sub.value;
      else { flat += '${'; unresolved = true; }
      rest = rest.slice(close + 1);
    }
    if (!unresolved) push(flat, lit.start);
  }

  // 4. base64 payloads: Buffer.from('<b64>', 'base64') / atob('<b64>')
  const markers = ['Buffer.from(', 'atob('];
  for (const marker of markers) {
    let from = 0;
    for (;;) {
      const at = content.indexOf(marker, from);
      if (at === -1) break;
      from = at + marker.length;
      let p = from;
      while (p < content.length && (content[p] === ' ' || content[p] === '\t')) p++;
      const lit = readQuoted(content, p);
      if (!lit || (lit.quote !== '"' && lit.quote !== "'")) continue;
      if (!looksLikeBase64(lit.value)) continue;
      if (marker === 'Buffer.from(') {
        const tail = content.slice(lit.end + 1, lit.end + 32);
        if (!/^\s*,\s*(['"`])base64\1\s*\)/.test(tail)) continue;
      }
      const decoded = Buffer.from(lit.value, 'base64').toString('utf-8');
      push(decoded, at);
    }
  }

  // 5. Plain literals written as escapes ('\x73\x68\x61\x32\x35\x36').
  // A literal with no backslash is already visible to the regexes; only the
  // escaped form needs decoding.
  for (const lit of lits) {
    if (lit.value.includes('\\')) push(lit.value, lit.start);
  }

  return out;
}

// ── Dependency inference ────────────────────────────────────────────

function loadPackageDeps(dir) {
  const pkgPath = path.join(dir, 'package.json');
  if (!fs.existsSync(pkgPath)) return {};
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));
    return { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  } catch (err) {
    // A manifest we cannot parse is a coverage hole, not a clean result:
    // dependency inference silently degrades to source-only. Say so.
    warn('cannot parse ' + pkgPath + ' (' + (err.code || err.message) + '); dependency inference skipped');
    return {};
  }
}

/**
 * Confidence is a claim about how the name was established, not about how much
 * we know regarding its parameters. CycloneDX defines
 * `evidence.identity[].confidence` as certainty about the identity of the
 * component, and its `technique` enum is
 * `#/definitions/componentIdentityEvidence/properties/methods/items/properties/technique`
 * (both bom-1.6.schema.json and bom-1.7.schema.json): one value per kind of
 * evidence, and nothing here reads `HIERARCHY[...].params`.
 *
 * A token in code means the algorithm is used at that call site. A declared
 * dependency means the capability is present, not that it is used - weaker
 * evidence, lower number. Name specificity (family-level vs parameter set) is
 * carried by `name` and `cryptoProperties`, which is where a consumer looks
 * for it; it must not leak into this number.
 */
const CONFIDENCE = Object.freeze({
  'source-code-analysis': 0.9,
  'manifest-analysis': 0.7,
});

/**
 * Match manifest dependencies against rules.
 * @returns {Map<string, {pkgName: string, confidence: number}>}
 */
function matchDeps(deps, rules) {
  /** @type {Map<string, {origins: Array<{pkgName:string, confidence:number}>}>} */
  const found = new Map();
  for (const [pkgName, _v] of Object.entries(deps || {})) {
    const algos = rules.packages[pkgName];
    if (!algos) continue;
    for (const algo of algos) {
      if (!found.has(algo)) found.set(algo, { origins: [] });
      found.get(algo).origins.push({ pkgName, confidence: CONFIDENCE['manifest-analysis'] });
    }
  }
  return found;
}

// ── Comment stripping ───────────────────────────────────────────────
//
// A comment is prose about the code, not a call site. On liboqs (1.94 M
// lines, 2026-11-21 benchmark) 18 of 18 "deprecated algorithm" hits were
// prose: "PCT for DSA keypairs" in a C block comment, and "SHA1
// instruction" in an ARM NEON comment. Matching comments costs recall
// nothing and precision everything.
//
// Strings are deliberately NOT stripped: `createHash('md5')`,
// `generateKeyPairSync('dsa')` and `EVP_get_digestbyname("sha1")` put the
// name inside a literal, and that literal is the evidence this scanner
// exists to collect. Only comments go.
//
// The pass replaces comment characters with spaces and keeps every
// newline, so offsets and line numbers stay identical to the raw file:
// the occurrence evidence must point at the real line, not a shifted one.
const C_LIKE_EXT = new Set([
  '.c', '.h', '.cc', '.cpp', '.hpp', '.cxx', '.js', '.cjs', '.mjs',
  '.ts', '.tsx', '.jsx', '.go', '.java', '.cs', '.rs', '.kt', '.swift',
]);

// True when the triple-quoted string at `from` is a statement in its own right:
// nothing but indentation before it on its line, and the nearest non-blank,
// non-comment line above opens a block (`def`, `class`, `if`, ...), or there is
// no such line at all. That is where PEP 257 puts a docstring. A string handed to
// a function fails the first test, which is what keeps data readable.
function isDocstringQuote(text, from) {
  const lineStart = text.lastIndexOf('\n', from - 1) + 1;
  if (text.slice(lineStart, from).trim() !== '') return false;
  let p = lineStart - 1;
  while (p >= 0) {
    const prevStart = text.lastIndexOf('\n', p - 1) + 1;
    const line = text.slice(prevStart, p).trim();
    if (line === '' || line.startsWith('#')) { p = prevStart - 1; continue; }
    return line.endsWith(':');
  }
  return true;
}

function stripComments(text, file) {
  const ext = path.extname(file).toLowerCase();
  const python = ext === '.py';
  // An unknown language is left alone: a wrong comment rule is worse than
  // no comment rule, because it can blank live code.
  if (!python && !C_LIKE_EXT.has(ext)) return text;
  // Cheap probe: no comment marker, no work. Most files in a C tree still
  // have a licence header, but generated tables and KAT vectors do not. A
  // Python file can carry a docstring and no `#`, so the probe has to look for
  // the triple quotes too -- otherwise a file whose only prose is a docstring
  // skips the pass that would have blanked it.
  if (text.indexOf(python ? '#' : '/') < 0
      && !(python && (text.includes('"""') || text.includes("'''")))) return text;

  // Ranges [start, end) of comment text. Two passes: one to find them, one
  // to apply. The first version blanked characters inside a `split('')`
  // array, which on a 64 MB tree pushed peak RSS from 58 MB to 106 MB, and
  // walked every character one at a time, which cost 44% scan time. Jumping
  // with indexOf keeps both proportional to the amount of comment text.
  //
  // Known limit, stated rather than papered over: a template literal that
  // contains a nested template (`` `${a ? `x` : `y`}` ``) ends at the inner
  // backtick, so a `//` after it inside the outer literal can be mistaken for
  // a comment. The failure mode is a lost match, never a stripped line of
  // code; nothing in the test corpus hits it. Regex literals such as
  // `/a\/b/` are the same class of limit.
  const ranges = [];
  const n = text.length;
  let i = 0;
  let mode = 'code'; // code | line | block | sq | dq | bq | tq1 | tq2
  let start = -1;

  // Position of the closing quote, ignoring escaped ones.
  function closeQuote(from, quote) {
    let j = from;
    for (;;) {
      const k = text.indexOf(quote, j);
      if (k < 0) return -1;
      let bs = 0;
      let p = k - 1;
      while (p >= from && text[p] === '\\') { bs++; p--; }
      if (bs % 2 === 0) return k;
      j = k + 1;
    }
  }

  while (i < n) {
    if (mode === 'code') {
      const c = text[i];
      const d = text[i + 1];
      if (python && c === '#') { start = i; mode = 'line'; i++; continue; }
      if (!python && c === '/' && d === '/') { start = i; mode = 'line'; i += 2; continue; }
      if (!python && c === '/' && d === '*') { start = i; mode = 'block'; i += 2; continue; }
      if (python && (text.startsWith("'''", i) || text.startsWith('"""', i))) {
        const triple = c === "'" ? "'''" : '"""';
        const k = text.indexOf(triple, i + 3);
        const end = k < 0 ? n : k + 3;
        // Only a docstring is prose. PEP 257 puts it in statement position --
        // module, class or function body -- while a triple-quoted string handed
        // to a function is data: `ctx.set_ciphers("""ECDHE-RSA-AES256-GCM""")`
        // has to stay readable. Blanking every triple quote lost those calls.
        // Blanked in place, so offsets and line numbers stay those of the raw
        // file.
        if (isDocstringQuote(text, i)) ranges.push([i, end]);
        i = end;
        continue;
      }
      if (c === "'" || c === '"' || (!python && c === '`')) {
        const k = closeQuote(i + 1, c);
        i = k < 0 ? n : k + 1;
        continue; // string literal: kept verbatim
      }
      i++;
      continue;
    }

    if (mode === 'line') {
      const k = text.indexOf('\n', i);
      const end = k < 0 ? n : k;
      if (end > start) ranges.push([start, end]);
      start = -1;
      i = k < 0 ? n : k + 1;
      mode = 'code';
      continue;
    }

    // block
    {
      const k = text.indexOf('*/', i);
      const end = k < 0 ? n : k + 2;
      if (end > start) ranges.push([start, end]);
      start = -1;
      i = end;
      mode = 'code';
    }
  }

  if (ranges.length === 0) return text;

  // Blank the comment ranges, keeping every newline so line numbers and
  // offsets still point at the real line of the raw file.
  const parts = [];
  let cursor = 0;
  for (const [from, to] of ranges) {
    parts.push(text.slice(cursor, from));
    parts.push(text.slice(from, to).replace(/[^\n\r]/g, ' '));
    cursor = to;
  }
  parts.push(text.slice(cursor));
  return parts.join('');
}

// ── Compound-name guard ─────────────────────────────────────────────
//
// "ML-DSA" and "SLH-DSA" reach the bare `dsa` rule only in their
// space-separated spellings ("ml dsa", "slh dsa"): the lookbehind in the
// rule already rejects the hyphenated and underscored forms, because `-`
// and `_` are word characters or explicitly excluded. Checking the family
// word here keeps the legacy rule a single readable line, and keeps the
// reason for the exception in one place.
const FAMILY_BEFORE_DSA = /(?:^|[^A-Za-z0-9])(?:ml|slh|hash|xmss|lms)[-_ ]$/i;

// ── Generic-argument guard (#308) ───────────────────────────────────
//
// `TRet<DSA>` and `Box<DSA>` name a type parameter, not the algorithm: an
// ML-DSA file reported classic DSA because `<` is not excluded by the
// lookbehind, so a generic argument list read as a use.
//
// Both sides of the shape have to hold. A generic list opens with `<` glued
// to an identifier; a comparison (`x < DSA`) has whitespace before it and a
// template placeholder (`<DSA>` in prose) has nothing. The name also has to
// be followed by something a type list allows (`>`, `,`, `[`, `extends`),
// which keeps a string literal (`'DSA'`) reporting.
const TYPE_ARG_OWNER = /[A-Za-z0-9_$\].]$/;
const TYPE_ARG_BODY = /^[\w\s,.:<>[\]"'|&?*]*$/;
const TYPE_ARG_AFTER = /^\s*(?:>|,|\)|\]|\[|\?|\*|\||&|extends\b|implements\b)/;

function insideTypeArgument(text, index, end) {
  if (!TYPE_ARG_AFTER.test(text.slice(end, end + 24))) return false;
  let depth = 0;
  for (let i = index - 1; i >= 0 && text[i] !== '\n'; i--) {
    if (text[i] === '>') depth++;
    else if (text[i] === '<') {
      if (depth > 0) { depth--; continue; }
      if (!TYPE_ARG_OWNER.test(text.slice(i - 1, i))) return false;
      const body = text.slice(i + 1, index);
      if (body.includes('&&') || body.includes('||')) return false;
      return TYPE_ARG_BODY.test(body);
    }
  }
  return false;
}

function suppressedByFamily(name, text, index) {
  if (name !== 'DSA') return false;
  if (FAMILY_BEFORE_DSA.test(text.slice(Math.max(0, index - 12), index))) return true;
  return insideTypeArgument(text, index, index + name.length);
}

// ── Not-a-use context ───────────────────────────────────────────────
//
// A name in a comment, a log line, a deny-list or a `False` switch is a
// mention, not a use. Reporting those is what produced 9 of the 16 false
// alarms in the ShorList measured run — "SHA-1 is used here" for a line that
// says SHA-1 is refused. The scanner cannot know intent. It can know these
// shapes, and silence about them is the honest answer, because a CBOM has no
// not-a-use marker to carry the distinction.
const COMMENTED_EXT = new Set([
  '.sh', '.bash', '.zsh', '.ksh', '.rb', '.php', '.pl', '.pm', '.ps1', '.bat', '.cmd',
  '.yaml', '.yml', '.toml', '.conf', '.cnf', '.cfg', '.ini', '.properties',
  '.tf', '.tfvars', '.xml', '.sql', '.mk', '.gradle',
]);
// Names of constructs that hold what must *not* be used.
const DENY_NAME = /\b(?:BLOCKED|REJECTED|DENIED|FORBIDDEN|DISABLED|BANNED|DENYLIST|BLACKLIST|UNSUPPORTED|DEPRECATED|REMOVED|PREVIOUS|IGNORED)\w*/i;
// Prose that says the name is not in force. Deliberately narrow: a word like
// "legacy" or "weak" describes a thing without negating it, so it stays out.
const NEGATED = /\b(?:undef|not|never|cannot|removed|removing|replaced|replaces|deprecated|disabled|denied|reject\w*|refus\w*|forbidden|blocked|banned|unsupported|unavailable|obsolete|skip\w*|TODO|FIXME|moved|do not|don't|without|no longer)\b/i;
// A call that takes its argument as text: what it logs is not a use.
const LOG_CALL = /\b(?:log|logger|logging|console|print|println|printf|fprintf|sprintf|puts|echo|warn|warning|error_log|eprintln|eprint|NSLog|syslog|alert|cerr|cout)\w*\s*[.(!<]/i;
const COMMENT_START = /^\s*(?:#|;|--|\/\/|\/\*|<!--|%)/;
// A name the code chooses is not a name the code uses. `class MlKem768Session`,
// `def mldsa65_sign` and `const mlkem768 = ...` declare a binding: the literal
// records what the author called it, not what the file calls. That is exactly
// the PQC-washing shape, where the identifiers claim ML-KEM and the calls are
// classical, and it is what produced the 4 api_call false alarms in ShorList
// 0.4.0 (ML-DSA 2/9, ML-KEM 2/16).
const DECLARES = /(?:^|[^A-Za-z0-9_$-])(?:class|def|function|fn|const|let|var|struct|enum|interface|type|typedef|func|proc|union|namespace|module)\s+$/;
// The character before the keyword must not be a hyphen either: `pkcs11-tool
// --key-type RSA:2048` is a CLI flag, not a type declaration, and reading it as
// one silenced a real RSA row (ShorList SL-3557).
const DECLARING_KEYWORD = '(?:class|def|function|fn|const|let|var|struct|enum|interface|type|typedef|func|proc)';
// A member call through a declared binding is normally the chosen name again --
// `mlkem768.generateKeys()` on an ECDH object is the decoy. These operations are
// different: a file that calls encapsulate/decapsulate through a binding is doing
// ML-KEM whatever the binding is called, so the label rule must not swallow it.
const PQ_MEMBER_CALL = /^\s*\.\s*(?:encapsulate|decapsulate|encap|decap)\b/i;
// The switch has to belong to the name: `{"Ed448": False}` denies Ed448,
// while `hashlib.md5(data, usedforsecurity=False)` is a use of MD5 with an
// apology attached. Only the first is silence.
const NAME_THEN_FALSE = /^(?:[^"']*["']\s*[:=]\s*(?:False|false|FALSE)|["']?\s*[:=]\s*(?:False|false|FALSE))\b/;
// "DEFAULT:-X25519MLKEM768", "+AESGCM:!ECDSA": a leading '-' or '!' in a
// colon-separated group list is an exclusion, and an exclusion is not a use.
const EXCLUDED = /(?:^|[:\s])[-!][A-Za-z0-9]*$/;
const JSON_DENY = /"Effect"\s*:\s*"Deny"/;
const JSON_ALLOW = /"Effect"\s*:\s*"Allow"/;

function lineContext(content, index) {
  let from = index;
  while (from > 0 && content[from - 1] !== '\n') from--;
  let to = index;
  while (to < content.length && content[to] !== '\n') to++;
  return { text: content.slice(from, to), col: index - from };
}

// An IAM-style policy denies by statement, so the enclosing object decides:
// `{"Effect": "Deny", ... "kms:SigningAlgorithm": "ECDSA_SHA_256"}` names an
// algorithm in order to forbid it.
function insideDeniedJsonStatement(content, index) {
  // Walk out through every enclosing object. A deny statement may hold the
  // algorithm two or three levels down (Statement -> Condition -> StringEquals
  // -> key), and only an outer block carries the "Effect".
  const opens = [];
  let depth = 0;
  for (let i = index; i >= 0; i--) {
    if (content[i] === '}') depth++;
    else if (content[i] === '{') {
      if (depth === 0) opens.push(i);
      else depth--;
    }
  }
  for (const from of opens) {
    let d = 0;
    for (let j = from; j < content.length; j++) {
      if (content[j] === '{') d++;
      else if (content[j] === '}') {
        d--;
        if (d === 0) {
          const block = content.slice(from, j + 1);
          if (JSON_DENY.test(block) && !JSON_ALLOW.test(block)) return true;
          break;
        }
      }
    }
  }
  return false;
}

function isNotAUse(content, start, end, file) {
  const { text, col } = lineContext(content, start);
  const before = text.slice(0, col);
  const after = text.slice(col + (end - start));
  const ext = path.extname(file).toLowerCase();
  // Comments: the C-like and Python ones were blanked by stripComments, so
  // only the extensions it does not touch are checked here. A file name with
  // no extension is config by convention (sshd_config).
  if (!ext || COMMENTED_EXT.has(ext)) {
    if (COMMENT_START.test(text)) return true;
    if (/(?:^|\s)(?:#|\/\/|--|;)\s/.test(before)) return true;
  }
  if (DENY_NAME.test(before)) return true;
  if (DECLARES.test(before)) return true;
  // A reference through a name this file declares (`mlkem768.generateKeys()`)
  // is the chosen name seen again, not a second piece of evidence. Checking that
  // the binding exists in this file keeps `MLKEM.encapsulate()` from a library
  // namespace, which is a real use, out of this branch.
  if (/^\s*\./.test(after) && !PQ_MEMBER_CALL.test(after)) {
    const name = content.slice(start, end);
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (new RegExp('(?:^|[^A-Za-z0-9_$-])' + DECLARING_KEYWORD + '\\s+' + escaped + '(?![A-Za-z0-9_$])').test(content)) return true;
  }
  if (EXCLUDED.test(before)) return true;
  if (NAME_THEN_FALSE.test(after)) return true;
  if (LOG_CALL.test(before)) return true;
  if (NEGATED.test(text)) return true;
  if (ext === '.json' && insideDeniedJsonStatement(content, start)) return true;
  return false;
}

// The derived-literal pass has no column to work from: the text it reports was
// reassembled from source fragments. Judging the whole line is the honest
// approximation, and it keeps a logged or commented-out reassembly quiet.
function isNotAUseLine(text, file) {
  const ext = path.extname(file).toLowerCase();
  if ((!ext || COMMENTED_EXT.has(ext)) && COMMENT_START.test(text)) return true;
  if (DENY_NAME.test(text)) return true;
  if (LOG_CALL.test(text)) return true;
  if (NEGATED.test(text)) return true;
  return false;
}

// ── Source scanning ─────────────────────────────────────────────────

function scanSource(root, rules) {
  /** @type {Map<string, Array<{location:string, line:number, symbol:string}>>} */
  const result = new Map();

  // Occurrences dropped by the per-algorithm cap, keyed by algorithm.
  const truncated = new Map();

  // String arguments of echo/printf in the file being scanned, when it is a
  // shell script. Set per file in walk(); null everywhere else.
  let shellQuoted = null;

  function addOcc(algoName, file, line, symbol, span) {
    // Printed text is not evidence: a quoted argument of echo/printf.
    if (shellQuoted && span && inRanges(shellQuoted, span.start)) return;
    algoName = canonicalModeName(algoName);
    if (!result.has(algoName)) result.set(algoName, []);
    const arr = result.get(algoName);
    const loc = path.relative(root, file).replace(/\\/g, '/');
    // One occurrence per (file, line, symbol). Overlapping patterns and the
    // literal-derivation pass used to report the same hit twice: duplicates
    // shipped in the BOM and burned the per-algorithm budget (issue #186).
    if (arr.some(o => o.location === loc && o.line === line && o.symbol === symbol)) return;
    // Same fact, two readers: a mode rule sees "SM4/CBC" inside the JCE
    // string "SM4/CBC/PKCS5Padding" and the JCE reader sees the whole
    // literal. Keep the longer symbol on that line; the shorter one is a
    // substring of it and adds no evidence.
    const lower = symbol.toLowerCase();
    if (arr.some(o => o.location === loc && o.line === line
      && o.symbol.length >= symbol.length && o.symbol.toLowerCase().includes(lower))) return;
    for (let k = arr.length - 1; k >= 0; k--) {
      const o = arr[k];
      if (o.location === loc && o.line === line && lower.includes(o.symbol.toLowerCase())) arr.splice(k, 1);
    }
    if (arr.length >= MAX_OCC_PER_ALGO) {
      truncated.set(algoName, (truncated.get(algoName) || 0) + 1);
      return;
    }
    arr.push({ location: loc, line, symbol, span });
  }

  function walk(d) {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); }
    catch (err) {
      warn('cannot read directory ' + d + ' (' + (err.code || err.message) + '); skipped');
      return;
    }
    for (const entry of entries) {
      if (entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) { walk(full); continue; }
      if (!SCAN_EXT.test(entry.name)) continue;
      if (SKIP_FILE_NAMES.has(entry.name.toLowerCase())) continue;
      if (MANIFEST_NAMES.has(entry.name.toLowerCase())) continue;
      let content;
      try {
        const st = fs.statSync(full);
        if (st.size > MAX_FILE_BYTES) {
          warn('skipped ' + path.relative(root, full) + ': ' + st.size + ' bytes exceeds ' + MAX_FILE_BYTES);
          continue;
        }
        const raw = fs.readFileSync(full, 'utf-8');
        // A BOM is a statement about what a codebase uses, not a usage of
        // it. Scanning one (ours or a vendor's) turns every component name
        // into an "occurrence" and the tool reports its own reflection.
        if (raw.slice(0, 400).includes('"bomFormat"')) {
          warn('skipped ' + path.relative(root, full) + ': CycloneDX document, not source');
          continue;
        }
        content = stripComments(raw, full);
      } catch (err) {
        warn('skipped ' + path.relative(root, full) + ': ' + (err.code || err.message));
        continue;
      }
      const shellExt = path.extname(full).toLowerCase();
      const shellScopes = (shellExt === '.sh' || shellExt === '.bash')
        ? shellEchoScopes(content)
        : null;
      shellQuoted = shellScopes ? shellScopes.quoted : null;
      for (const { re, algs } of rules.sourcePatterns) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(content)) !== null) {
          if (isNotAUse(content, m.index, m.index + m[0].length, full)) continue;
          const line = content.slice(0, m.index).split('\n').length;
          const span = { start: m.index, end: m.index + m[0].length };
          for (const a of algs) {
            const name = a.replace(/\$(\d+)/g, (_, i) => m[i]);
            if (suppressedByFamily(name, content, m.index)) continue;
            addOcc(name, full, line, m[0], span);
          }
        }
      }
      // Call-site arguments, read lexically (see collectCipherCallSites).
      for (const site of collectCipherCallSites(content)) {
        addOcc(site.algorithm, full, site.line, site.text, { start: site.index, end: site.index + CIPHER_CALL.length });
      }
      for (const site of collectJceCalls(content)) {
        addOcc(site.algorithm, full, site.line, site.text, { start: site.index, end: site.index + site.text.length });
      }
      for (const site of collectGoModeCalls(content)) {
        addOcc(site.algorithm, full, site.line, site.text, { start: site.index, end: site.index + site.text.length });
      }
      // Registered identifiers: TLS cipher suites and groups, curve names,
      // SSH/IKE/JWA names. These are read structurally, not from a word list
      // of whole strings, so a suite the scanner has never seen still lands
      // on the right families (see registry-identifiers.cjs).
      for (const site of collectRegistrySites(content)) {
        if (isNotAUse(content, site.index, site.end, full)) continue;
        const line = content.slice(0, site.index).split('\n').length;
        for (const a of site.algorithms) {
          addOcc(a, full, line, site.symbol, { start: site.index, end: site.index + site.symbol.length });
        }
      }
      // Shell scripts declare the algorithm as a command argument; see
      // collectShellCommands for why the name rules cannot see it.
      if (shellScopes) {
        for (const site of collectShellCommands(content)) {
          if (inRanges(shellScopes.cmd, site.index)) continue;
          if (isNotAUse(content, site.index, site.end, full)) continue;
          const line = content.slice(0, site.index).split('\n').length;
          addOcc(site.algorithm, full, line, site.symbol, { start: site.index, end: site.end });
        }
      }
      // Second pass over names assembled from literals (concat / join /
      // template / base64 / escaped bytes). Occurrences are reported at
      // the line where the literal is written.
      for (const lit of deriveLiterals(content)) {
        if (isNotAUseLine(lineTextAt(content, lit.line), full)) continue;
        for (const { re, algs } of rules.sourcePatterns) {
          const scan = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
          let lm;
          while ((lm = scan.exec(lit.text)) !== null) {
            const span = { start: lm.index, end: lm.index + lm[0].length };
            for (const a of algs) {
              const name = a.replace(/\$(\d+)/g, (_, i) => lm[i]);
              addOcc(name, full, lit.line, lm[0], span);
            }
            if (lm[0].length === 0) break;
          }
        }
      }
    }
  }
  walk(root);
  // Side channel on the returned Map: callers that only read entries are
  // unaffected, while main() can report what the cap swallowed.
  result.truncated = truncated;
  return result;
}

// ── Occurrence deduplication ────────────────────────────────────────

/**
 * For each (file,line) position, if a family has both a specific match
 * (with params) and a generic match (without params), drop the generic.
 * Prevents e.g. "ml-dsa-65" from producing both ML-DSA-65 and ML-DSA.
 */
function deduplicateOccurrences(source) {
  // 1. Flatten occurrences with span → [{algoName, family, params, location, line, start, end}]
  const flat = [];
  for (const [algoName, occs] of source) {
    const h = HIERARCHY[algoName];
    if (!h) continue;
    for (const o of occs) {
      flat.push({
        algoName, family: h.family, params: h.params,
        location: o.location, line: o.line,
        start: o.span.start, end: o.span.end,
      });
    }
  }

  // 2. Collect spans of all specific matches
  const specificSpans = flat
    .filter(e => e.params !== null)
    .map(e => ({ location: e.location, line: e.line, start: e.start, end: e.end }));

  function covers(outer, inner) {
    return outer.location === inner.location
      && outer.line === inner.line
      && outer.start <= inner.start
      && outer.end >= inner.end;
  }

  // 3. Drop generic occurrences whose span is covered by a specific match
  const drop = new Set(); // "algoName@location:line:start:end"
  for (const e of flat) {
    if (e.params !== null) continue; // keep all specifics
    const absorbed = specificSpans.some(s => covers(s, e));
    if (absorbed) drop.add(`${e.algoName}@${e.location}:${e.line}:${e.start}:${e.end}`);
  }

  // 4. Rebuild
  const out = new Map();
  for (const [algoName, occs] of source) {
    const kept = occs.filter(o => !drop.has(`${algoName}@${o.location}:${o.line}:${o.span.start}:${o.span.end}`));
    if (kept.length) out.set(algoName, kept);
  }
  return out;
}

// ── Provenance merge ────────────────────────────────────────────────

/**
 * Merge dependency and source results into components with provenance evidence.
 *
 * Merge rule: exact-name match on both sides → one identity with two methods.
 * Single source → one identity with one method.
 * Different names → separate components (by union iteration).
 *
 * @param {Map<string, {pkgName:string, confidence:number}>} fromDeps
 * @param {Map<string, Array<{location:string, line:number, symbol:string}>>} fromSource
 * @returns {Array<object>} components
 */
function mergeEvidence(fromDeps, fromSource, truncated) {
  const names = new Set([...fromDeps.keys(), ...fromSource.keys()]);
  const components = [];

  for (const name of names) {
    const depInfo = fromDeps.get(name);
    const srcOccs = fromSource.get(name) || [];
    const methods = [];

    // Bug 3 fix: one method per dependency origin
    if (depInfo) {
      for (const o of depInfo.origins) {
        methods.push({
          technique: 'manifest-analysis',
          confidence: o.confidence,
          value: o.pkgName,
        });
      }
    }
    if (srcOccs.length) {
      // `params` used to decide this number, which made a family-level name
      // (ML-KEM) look like weaker evidence than a parameterised one
      // (ML-KEM-768). It no longer participates: see ADR-0001.
      methods.push({
        technique: 'source-code-analysis',
        confidence: CONFIDENCE['source-code-analysis'],
        value: srcOccs[0].symbol,
      });
    }

    // Bug 1 fix: omit line for manifest occurrences (unknown real line)
    const occurrences = [];
    if (depInfo) {
      for (const o of depInfo.origins) {
        occurrences.push({ location: 'package.json', symbol: o.pkgName });
      }
    }
    // Strip internal span fields from source occurrences before output
    for (const src of srcOccs) {
      const { span, ...clean } = src;
      occurrences.push(clean);
    }

    const identityConf = methods.length
      ? Math.max(...methods.map(m => m.confidence))
      : 0.5;

    const comp = {
      type: 'cryptographic-asset',
      name,
      'bom-ref': `crypto:${name}`,
      evidence: {
        identity: [{
          field: 'name',
          confidence: identityConf,
          concludedValue: name,
          methods,
        }],
        occurrences,
      },
    };

    const meta = lookupMeta(name);
    const regSize = meta ? null : registrySize(name);
    if (!meta && regSize) {
      // A curve or a finite-field group has no entry in algo-metadata.json,
      // but the identifier itself states its size. Emitting only the size
      // (and no level, no primitive) says exactly what was read.
      comp.cryptoProperties = {
        assetType: 'algorithm',
        relatedCryptoMaterialProperties: { size: regSize },
      };
    }
    if (meta) {
      comp.cryptoProperties = {
        assetType: meta.assetType,
        algorithmProperties: meta.algorithmProperties,
      };
      const props = [];
      // The language is a property of the hit, not of the algorithm.
      // `implementationPlatform` in the metadata table records where the
      // *reference* implementation lives, so it is only a fallback for a
      // component known from a dependency manifest, where no file was read.
      // A component with occurrences in data files only has no observed
      // language: saying "javascript" there would be a claim the scan did
      // not check.
      const languages = languagesFromOccurrences(occurrences);
      const noFileWasRead = !occurrences.some((o) => !DATA_EXT.has(extOf(o.location)));
      const implementationLanguages = languages.length
        ? languages.join(', ')
        : noFileWasRead
          ? meta.implementationPlatform
          : '';
      if (implementationLanguages) {
        props.push({ name: 'fibemate:implementationLanguages', value: implementationLanguages });
      }
      if (meta.certificationLevel) {
        props.push({ name: 'fibemate:testingStatus', value: meta.certificationLevel });
      }
      if (meta.quantumSecurity && meta.quantumSecurity.level) {
        props.push({ name: 'fibemate:quantumSecurity:level', value: meta.quantumSecurity.level });
      }
      if (props.length) comp.properties = props;
    }

    // Never let the cap look like a count: a component at the limit says so
    // and reports a lower bound for the real hit count (issue #186).
    const dropped = truncated && truncated.get(name);
    if (dropped) {
      comp.properties = comp.properties || [];
      comp.properties.push({ name: 'fibemate:occurrencesTruncated', value: String(dropped) });
      comp.properties.push({ name: 'fibemate:occurrenceCountAtLeast', value: String(occurrences.length + dropped) });
    }

    components.push(comp);
  }

  return components.map(withCurveAndParameterSet).sort((a, b) => a.name.localeCompare(b.name));
}

// ── Parameter set and curve ──

// The scanner spells the Montgomery curves the way RFC 7748 does (`X25519`);
// the 1.7 enumeration names the underlying curve and namespaces every member.
// For NIST, SECG, brainpool and x962 names the two vocabularies agree on the
// last segment, so the mapping is a prefix, not a translation table.
const ELLIPTIC_CURVE_PREFIX = [
  ['P-', 'nist/'], ['K-', 'nist/'], ['B-', 'nist/'],
  ['secp', 'secg/'], ['sect', 'secg/'],
  ['brainpool', 'brainpool/'],
  ['prime', 'x962/'],
];
const MONTGOMERY_CURVE = {
  X25519: 'other/Curve25519',
  X448: 'other/Curve448',
  Ed25519: 'other/Ed25519',
  Ed448: 'other/Ed448',
};

function ellipticCurveOf(curve) {
  if (!curve) return null;
  if (MONTGOMERY_CURVE[curve]) return MONTGOMERY_CURVE[curve];
  const hit = ELLIPTIC_CURVE_PREFIX.find(([prefix]) => curve.startsWith(prefix));
  return hit ? hit[1] + curve : null;
}

// The curve a component name states, if it states one. `EC-P-256` and
// `ECDH-x25519` name the curve; bare `ECDH` does not, and neither does a
// cipher suite that merely implies a key exchange.
function curveOfName(name) {
  if (/^X(?:25519|448)$/.test(name)) return name;
  const ed = /^EdDSA-(Ed\d+)$/.exec(name);
  if (ed) return ed[1];
  const ec = /^(?:EC|ECDH)-(.+)$/.exec(name);
  if (!ec) return null;
  return CURVE_CANON.get(ec[1].toLowerCase()) || null;
}

// Only what the identifier itself states. `ML-KEM-768` states its parameter
// set; `AES` states nothing, and the key size seen at one call site is a
// property of that call, not of the algorithm.
const PARAMETER_SET = [
  [/^ML-KEM-(\d+)$/, 1],
  [/^ML-DSA-(\d+)$/, 1],
  [/^DH-(?:ffdhe|modp)(\d+)$/, 1],
  [/^(?:AES|ARIA|Camellia)-(\d+)$/, 1],
];

function parameterSetOf(name) {
  for (const [re, group] of PARAMETER_SET) {
    const m = re.exec(name);
    if (m) return m[group];
  }
  return null;
}

function withCurveAndParameterSet(comp) {
  const cp = comp.cryptoProperties;
  if (!cp) return comp;
  const curve = curveOfName(comp.name);
  const parameterSet = parameterSetOf(comp.name);
  if (!curve && !parameterSet) return comp;

  const ap = { ...(cp.algorithmProperties || {}) };
  if (parameterSet && ap.parameterSetIdentifier === undefined) {
    ap.parameterSetIdentifier = parameterSet;
  }
  if (curve) {
    if (ap.curve === undefined) ap.curve = curve;
    const enumerated = ellipticCurveOf(curve);
    if (enumerated && ap.ellipticCurve === undefined) ap.ellipticCurve = enumerated;
  }
  return { ...comp, cryptoProperties: { ...cp, algorithmProperties: ap } };
}

// ── Output ──────────────────────────────────────────────────────────

/**
 * Deterministic BOM identity: `urn:uuid:` derived from the document body.
 *
 * A random v4 would make every scan of an unchanged tree a different
 * document, which defeats the one thing a serial number is for — telling
 * "the same BOM, re-run" apart from "the tree changed". Hashing the body
 * distinguishes those two cases without a database.
 *
 * The version nibble is 8 (RFC 9562 "custom"), not 4: this value is not
 * random, and claiming randomness would be a lie the format can express.
 * With SOURCE_DATE_EPOCH set, two runs over the same tree produce byte
 * identical documents and therefore the same serial number.
 */
function contentUuid(payload) {
  const digest = crypto.createHash('sha256').update(payload, 'utf8').digest();
  const bytes = Buffer.from(digest.subarray(0, 16));
  bytes[6] = (bytes[6] & 0x0f) | 0x80; // version 8: custom/derived, not random
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant (10xx)
  const hex = bytes.toString('hex');
  return (
    'urn:uuid:' +
    hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' +
    hex.slice(16, 20) + '-' + hex.slice(20)
  );
}

// Fields present in 1.7 and absent from 1.6. Both live under
// `algorithmProperties`, which sets additionalProperties:false in both
// versions, so emitting one under 1.6 is a validation failure rather than a
// harmless extra. Down-converting loses them - that is a schema limit, and
// saying so out loud is the difference between a limit and a bug.
const SPEC_17_ONLY = { algorithmProperties: ['algorithmFamily', 'ellipticCurve'] };

function componentsForSpec(components, specVersion) {
  if (specVersion !== '1.6') return components;
  return components.map((comp) => {
    const cp = comp.cryptoProperties;
    if (!cp || !cp.algorithmProperties) return comp;
    const ap = { ...cp.algorithmProperties };
    let changed = false;
    for (const field of SPEC_17_ONLY.algorithmProperties) {
      if (field in ap) {
        delete ap[field];
        changed = true;
      }
    }
    return changed ? { ...comp, cryptoProperties: { ...cp, algorithmProperties: ap } } : comp;
  });
}

function toCycloneDX(components, specVersion, identity) {
  const metadata = {};
  // `metadata.component` is the subject of the BOM: without it a consumer can
  // read the inventory but cannot tell whose inventory it is, which is the
  // first question every procurement review asks. It is omitted rather than
  // defaulted when not supplied — a guessed subject is worse than a missing
  // one, because a missing subject is visibly missing while a guessed one is
  // silently wrong. cbom-validate reports the omission as E2.
  if (identity) metadata.component = identity;
  metadata.timestamp = process.env.SOURCE_DATE_EPOCH
    ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000).toISOString()
    : new Date().toISOString();
  // SOURCE_DATE_EPOCH makes the document reproducible, which is what lets
  // CI assert that the committed sample still equals a fresh scan. Without
  // it a sample checked into the repository goes stale silently — the
  // 0.2.1 sample in this directory did exactly that.
  metadata.tools = [{ name: 'cbom-scan', version: PKG.version, vendor: 'FIBEMATE' }];

  const document = {
    bomFormat: 'CycloneDX',
    specVersion,
    version: 1,
    // `nistQuantumSecurityLevel` is deliberately absent from every component:
    // this scan is file-level, so any integer in 0..6 would be an invented
    // assessment. Omission says "unknown", and the note below says so out
    // loud, because a consumer that folds absent into 0 would otherwise read
    // an inventory as a claim that nothing is quantum-safe.
    properties: [
      {
        name: 'fibemate:nistQuantumSecurityLevel:semantics',
        value: 'omitted means unknown/unassessed, never 0',
      },
    ],
    metadata,
    components,
  };

  // Hashed over the whole document except this field, so the identity is a
  // function of what the document says, not of when or where it was written.
  // The identity covers the inventory, not the rendition. `timestamp` and
  // `specVersion` are outside the hash on purpose:
  //   - timestamp changes on every run, so including it would mint a new
  //     identity for an unchanged tree and break exactly the drift detection
  //     this number exists to support;
  //   - specVersion is a serialization choice, so a converter that re-emits
  //     the same findings as 1.6 must not change the identity (the fidelity
  //     property #455/#456 are about).
  // The subject is inside it: the same code shipped as a different product is
  // a different inventory, and two products should not share an identity.
  const serialNumber = contentUuid(
    JSON.stringify({
      component: document.metadata.component || null,
      components: document.components,
    })
  );

  // Rebuilt rather than mutated so `serialNumber` sits next to `specVersion`
  // where CycloneDX examples put it. Key order does not affect the hash: it
  // was taken before this field existed.
  // The serial was taken over the full inventory, so a 1.6 rendition of the
  // same tree keeps its identity even though it carries fewer fields.
  return {
    bomFormat: document.bomFormat,
    specVersion: document.specVersion,
    serialNumber,
    version: document.version,
    properties: document.properties,
    metadata: document.metadata,
    components: componentsForSpec(document.components, specVersion),
  };
}
// ── Entry point ─────────────────────────────────────────────────────

const SPEC_VERSIONS = ['1.6', '1.7'];
const DEFAULT_SPEC = '1.7';
// CycloneDX component types that make sense as the subject of a product CBOM.
// Deliberately narrow: 'cryptographic-asset' as the subject of a CBOM is a
// category error, and 'file' describes an artefact rather than a product.
const COMPONENT_TYPES = [
  'application',
  'library',
  'framework',
  'container',
  'operating-system',
  'device',
  'firmware',
  'platform',
];
const USAGE = [
  'usage: cbom-scan [--dir <path>] [--out <file>] [--spec 1.6|1.7]',
  '                  [--component-name <name> --component-version <ver>',
  '                   [--component-type <type>] [--supplier <name>]]',
  '       cbom-scan --version',
].join('\n');

const VALUE_FLAGS = [
  '--dir',
  '--out',
  '--spec',
  '--component-name',
  '--component-version',
  '--component-type',
  '--supplier',
];

/**
 * Reject unknown arguments instead of treating them as "scan the current
 * directory": an unrecognised flag used to produce a full BOM on stdout with
 * exit 0, so a version probe looked like a successful scan (#254).
 */
function validateArgs(args) {
  let version = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--version' || arg === '-v' || arg === 'version') {
      version = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const name = eq === -1 ? arg : arg.slice(0, eq);
      if (!VALUE_FLAGS.includes(name)) return { error: 'unknown option: ' + arg };
      if (eq !== -1) {
        if (arg.slice(eq + 1) === '') return { error: name + ' needs a value' };
      } else {
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) return { error: name + ' needs a value' };
        i++;
      }
      continue;
    }
    return { error: 'unknown argument: ' + arg };
  }
  return { version };
}

/**
 * Read `--flag value` or `--flag=value`.
 *
 * The equals form used to be invisible to the parser: `--dir=./x` left the
 * directory at process.cwd() and scanned the wrong tree without complaining.
 * A flag that is silently ignored is worse than a flag that errors.
 */
function readFlag(args, name) {
  const eqPrefix = name + '=';
  let value = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === name) {
      const next = args[i + 1];
      if (next === undefined || next.startsWith('--')) return { error: name + ' needs a value' };
      value = next;
    } else if (args[i].startsWith(eqPrefix)) {
      value = args[i].slice(eqPrefix.length);
    }
  }
  if (value === '') return { error: name + ' needs a value' };
  return { value };
}

function fail(message) {
  console.error(USAGE);
  console.error('  ' + message);
  process.exit(2);
}

/**
 * Build the BOM subject from flags.
 *
 * All four flags describe one object, so supplying any of them without
 * `--component-name` is a usage error: a version or a supplier with no
 * subject cannot be attached to anything, and silently dropping it would
 * make the command look like it accepted something it ignored
 * — the same class of bug as `--dir=./x` being parsed as no flag at all.
 */
function readIdentity(flags) {
  const { name, version, type, supplier } = flags;
  if (name === null) {
    if (version !== null || type !== null || supplier !== null) {
      return {
        error:
          '--component-name is required when --component-version/--component-type/--supplier is given',
      };
    }
    return { value: null };
  }
  if (type !== null && !COMPONENT_TYPES.includes(type)) {
    return {
      error: '--component-type must be one of ' + COMPONENT_TYPES.join(', ') + ' (got "' + type + '")',
    };
  }
  const component = { type: type === null ? 'application' : type, name };
  if (version !== null) component.version = version;
  if (supplier !== null) component.supplier = { name: supplier };
  return { value: component };
}

function main() {
  const args = process.argv.slice(2);
  const parsedArgs = validateArgs(args);
  if (parsedArgs.error) fail(parsedArgs.error);
  if (parsedArgs.version) {
    console.log(`cbom-tools ${PKG.version}`);
    process.exit(0);
  }

  const dirFlag = readFlag(args, '--dir');
  if (dirFlag.error) fail(dirFlag.error);
  const dir = dirFlag.value === null ? process.cwd() : dirFlag.value;

  const outFlag = readFlag(args, '--out');
  if (outFlag.error) fail(outFlag.error);
  const outPath = outFlag.value;

  const specFlag = readFlag(args, '--spec');
  if (specFlag.error) fail(specFlag.error);
  const specVersion = specFlag.value === null ? DEFAULT_SPEC : specFlag.value;
  if (!SPEC_VERSIONS.includes(specVersion)) {
    fail('--spec must be one of ' + SPEC_VERSIONS.join(', ') + ' (got "' + specVersion + '")');
  }

  // A path that does not exist used to produce an empty CBOM and exit 0.
  // Downstream that reads as "no cryptography here" — a false clean result
  // on a typo. Refuse instead; see README "Exit codes".
  const identityFlags = {};
  for (const [flag, key] of [
    ['--component-name', 'name'],
    ['--component-version', 'version'],
    ['--component-type', 'type'],
    ['--supplier', 'supplier'],
  ]) {
    const parsed = readFlag(args, flag);
    if (parsed.error) fail(parsed.error);
    identityFlags[key] = parsed.value;
  }
  const identity = readIdentity(identityFlags);
  if (identity.error) fail(identity.error);

  let dirStat;
  try { dirStat = fs.statSync(dir); }
  catch (err) {
    fail('--dir not found: ' + dir + ' (' + (err.code || err.message) + ')');
  }
  if (!dirStat.isDirectory()) fail('--dir is not a directory: ' + dir);

  const deps = loadPackageDeps(dir);
  const fromDeps = matchDeps(deps, DEFAULT_RULES);
  const rawSource = scanSource(dir, DEFAULT_RULES);
  const fromSource = deduplicateOccurrences(rawSource);
  const truncated = rawSource.truncated || new Map();
  const components = mergeEvidence(fromDeps, fromSource, truncated);
  if (truncated.size) {
    const parts = [...truncated.entries()].map(([n, c]) => `${n}+${c}`).join(', ');
    warn(`occurrence cap ${MAX_OCC_PER_ALGO} reached (dropped: ${parts}); affected components carry fibemate:occurrencesTruncated`);
  }
  const bom = toCycloneDX(components, specVersion, identity.value);

  const output = JSON.stringify(bom, null, 2);
  if (outPath) {
    fs.writeFileSync(outPath, output, 'utf-8');
    console.error(`cbom-scan: wrote ${components.length} algorithms to ${outPath} (CycloneDX ${specVersion})`);
  } else {
    console.log(output);
  }
  process.exit(0);
}

if (require.main === module) {
  main();
}

module.exports = {
  DEFAULT_RULES,
  CONFIDENCE,
  deriveLiterals,
  collectCipherCallSites,
  decodeEscapes,
  scanSource,
  deduplicateOccurrences,
  mergeEvidence,
  toCycloneDX,
  lookupMeta,
};