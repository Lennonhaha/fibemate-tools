'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
// "xsalsa20" appears inside these names, but not as the algorithm's identifier:
// the letters in front are why the lookbehind rejects them (#315).
const myxsalsa20Wrapper = 1;
const sha256xsalsa20mix = 2;

module.exports = { myxsalsa20Wrapper, sha256xsalsa20mix };
