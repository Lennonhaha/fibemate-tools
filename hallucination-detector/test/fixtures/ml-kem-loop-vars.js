// SPDX-License-Identifier: Apache-2.0
// 误报夹具：注释里的示例参数、循环变量、派生式都不是域参数
// 文件名不含算法标识，靠源码注释里的 ml-kem-768 触发查表
const eta = 2;

function permute() {
  for (let k = 0; k < 3; k++) {
    // ML-KEM-1024 用 (k=4, du=11, dv=5)，此处只是说明文字
    step(k);
  }
  let rem = 9, q = 0;
  const n = 2 * eta;
  return rem + q + n;
}

function step(x) { return x; }

module.exports = { permute };
