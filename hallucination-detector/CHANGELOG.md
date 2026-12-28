# crypto-hallucination-detector changelog

## 0.1.4

The fixes merged to `main` since the previous release had not been published.

- Domain-params scanner no longer reports false positives on valid parameter
  literals (#271). It now knows ml-kem-512, ml-dsa-44 and ml-dsa-87; infers the
  parameter table from the file name first and falls back to a family union
  when a file holds several parameter sets; extracts constants from masked
  source with an end-of-expression requirement; skips values <= 1 and
  for-headers. Wrong values are still reported (q=3330, k=5 covered by tests).
- `npm test` in the unpacked npm package fails clearly instead of crashing with
  MODULE_NOT_FOUND (#327). The tarball ships runtime files only, so
  `test-guard.cjs` (now in `files`) prints "Tests are not shipped in the npm
  package." and exits 1. The source-repository suite runs sample,
  domain-params and contract tests.
- `package-lock.json` is committed (#219). The package declares no
  dependencies and had no lockfile, so `npm audit` answered ENOLOCK.

## 0.1.3

Release process only; detection behaviour is unchanged from `0.1.3-rc.1`.

- Releases are now produced **only** by pushing a `hallucination-detector-v<version>`
  tag. `workflow_dispatch` is a rehearsal and cannot publish.
- Fixes the provenance record for future releases. `0.1.2` was published from `main`,
  so its provenance says `refs/heads/main` while the tag points at another commit.
  Content matched, evidence did not. `0.1.2` stays marked as failed in the audit table;
  a published provenance record cannot be rewritten.
