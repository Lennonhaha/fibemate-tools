'use strict';
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
// Fixed recall sample: the algorithm literal is selected through a variable.
const selected = process.env.CIPHER || 'aes-256-gcm';
const cipher = crypto.createCipheriv(selected, key, iv);

module.exports = { cipher };
