'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
// Fixed recall sample: compound XSalsa20-Poly1305 identifier (#315).
function openSealedBox(box, nonce, key) {
  return xsalsa20_poly1305_open(box, nonce, key);
}

module.exports = { openSealedBox };
