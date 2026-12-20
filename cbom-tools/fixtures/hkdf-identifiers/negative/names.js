'use strict';
// SPDX-License-Identifier: Apache-2.0
// "hkdf" appears inside these names, but not as the algorithm's identifier:
// the letters in front are why the lookbehind rejects them. Without that
// guard the widened rule would report every `myHkdf...` and `sha256hkdf`.
const myhkdfExtract = 1;
const sha256hkdf = 2;

module.exports = { myhkdfExtract, sha256hkdf };
