'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
// Fixed recall sample: a hand-written HKDF helper, not crypto.hkdfSync.
function hkdfExtract(salt, ikm) {
  return hmac(salt, ikm);
}

function hkdfExpand(prk, info, length) {
  return expand(prk, info, length);
}

const prk = hkdfExtract(salt, ikm);
const okm = hkdfExpand(prk, info, 32);

module.exports = { prk, okm };
