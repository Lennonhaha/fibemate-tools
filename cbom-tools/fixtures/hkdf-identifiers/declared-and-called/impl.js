'use strict';
// SPDX-License-Identifier: Apache-2.0
// The shape #307 describes: the file writes its own HKDF and uses it.
function hkdfExtract(salt, ikm) {
  return mac(salt, ikm);
}

function hkdfExpand(prk, info, length) {
  return mac(prk, info).slice(0, length);
}

const prk = hkdfExtract(salt, ikm);
const okm = hkdfExpand(prk, info, 32);

module.exports = { prk, okm };
