// SPDX-License-Identifier: Apache-2.0
// 参数集并列文件：同一文件里 512/768/1024 三套参数共存是正常写法，不应逐条判错
const SETS = {
  'ML-KEM-512':  { q: 3329, n: 256, k: 2 },
  'ML-KEM-768':  { q: 3329, n: 256, k: 3 },
  'ML-KEM-1024': { q: 3329, n: 256, k: 4 },
};
module.exports = SETS;
