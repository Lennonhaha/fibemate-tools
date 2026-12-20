'use strict';
// SPDX-License-Identifier: Apache-2.0
// Snake-case spelling, same gap: `\bhkdf\b` cannot reach past the underscore.
const prk = hkdf_extract(salt, ikm);
const okm = hkdf_expand(prk, info, 32);

module.exports = { prk, okm };
