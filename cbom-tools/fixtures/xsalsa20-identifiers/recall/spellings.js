'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
// The existing standalone spellings must keep reporting after the #315 fix.
const a = xsalsa20(key, nonce);
const b = 'xsalsa20-poly1305';
const c = 'XSalsa20';

module.exports = { a, b, c };
