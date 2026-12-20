'use strict';
// SPDX-License-Identifier: Apache-2.0
// The functions come from elsewhere: no declaration in this file to suppress.
const prk = hkdfExtract(salt, ikm);
const okm = hkdfExpand(prk, info, 32);

module.exports = { prk, okm };
