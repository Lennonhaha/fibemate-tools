// SPDX-License-Identifier: Apache-2.0
// #308 fixture: DSA appears only as a generic type argument.
function getSigner(opts_: Args<SignerOpts>): Ret<DSA> {
  return sign(opts_);
}
export const sig44: Ret<DSA> = sign({});
const box: Box<DSA> = null;
const map: Map<string, DSA> = new Map();
function f<T extends IAlgorithm<DSA>>(x: T): T { return x; }
