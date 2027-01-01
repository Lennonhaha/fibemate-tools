'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// #315: compound identifiers are the only XSalsa20 evidence in this file.
const ct = xsalsa20Encrypt(key, nonce, message);
const pt = xsalsa20_poly1305_open(ciphertext, nonce, key);

module.exports = { ct, pt };
