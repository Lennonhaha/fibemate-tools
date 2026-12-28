# fibemate-xdiff changelog

## 0.1.3

The fixes merged to `main` since the previous release had not been published.

- js-mlkem implementations are loaded inside the seeded call (#234). The
  adapter re-requires the implementation in keygen, encapsulate and decapsulate
  and drops it again in `finally`, so each seeded call sees the RNG shim
  installed by withSeed instead of the `globalThis.crypto` reference captured
  at init. Previously seeded runs kept the real RNG, determinism failed and KAT
  injection had no effect.
- `npm test` in the unpacked npm package fails clearly instead of crashing with
  MODULE_NOT_FOUND (#327). The tarball ships runtime files only, so
  `test-guard.cjs` (now in `files`) prints "Tests are not shipped in the npm
  package." and exits 1. The source-repository suite still runs `test/run.js`
  and `test/mutation.js` through the same guard.
- The KAT regression no longer asserts a fixed mismatch count against a sibling
  fibemate-core checkout (#251). It asserts engine self-consistency — a
  mismatch must become an error finding, an all-pass run must not — and adds a
  synthetic bad implementation as a negative control. Test only; `test/` is not
  part of the npm tarball.
