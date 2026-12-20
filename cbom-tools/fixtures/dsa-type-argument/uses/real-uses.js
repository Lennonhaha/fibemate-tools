// SPDX-License-Identifier: Apache-2.0
// #308 fixture: real DSA uses that must keep reporting.
const a = crypto.createSign('DSA');
const b = DSA_generate_parameters_ex(ctx, 2048, null, 0, null, null, null);
const c = dsa_sign(0, digest, 32, sig, len, dsa);
const d = 'DSA';
const e = generateKeyPairSync('dsa', { modulusLength: 2048 });
