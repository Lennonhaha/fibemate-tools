'use strict';
// SPDX-License-Identifier: Apache-2.0
// "hkdf" appears inside these names, but not as the algorithm's identifier:
// the letter, digit or underscore in front is why the lookbehind rejects them.
// Without that guard the widened rule would report every `myHkdf...`, `sha256hkdf`
// and `my_hkdfX`.
const myhkdfExtract = 1;
const sha256hkdf = 2;
const my_hkdfX = 3;

module.exports = { myhkdfExtract, sha256hkdf, my_hkdfX };
