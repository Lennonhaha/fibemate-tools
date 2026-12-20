'use strict';
// SPDX-License-Identifier: Apache-2.0
// The spellings 0.3.6 already handled: they must keep reporting.
const a = crypto.hkdfSync('sha256', ikm, salt, info, 32);
const b = hkdf(ikm, salt);
const c = 'HKDF-SHA256';

module.exports = { a, b, c };
