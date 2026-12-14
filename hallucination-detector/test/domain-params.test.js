#!/usr/bin/env node
'use strict';
/*
 * domain-params.test.js — 域参数误报回归（2026-12-09）
 *
 * 三类误报各一条夹具 + 一条反向夹具：
 *   1) 同族其它参数集（k=2 / k=4）不应被判成 ml-kem-768 的错误参数；
 *   2) 参数集并列文件（512/768/1024 共存）应按族内并集校验；
 *   3) 注释示例、for 循环变量、派生式（n = 2 * eta）不应被当成常量；
 *   4) 真错值（q=3330、k=5）必须仍被点名。
 *
 * 运行：node test/domain-params.test.js
 * 退出码：0 = 全通过；1 = 失败
 */
const fs = require('fs');
const path = require('path');
const { analyzeDomainParams, extractParamConstants, inferAlgorithmCandidates } = require('../src/domain-params');

const dir = __dirname;
const fixture = (name) => path.join(dir, 'fixtures', name);

function analyze(name) {
  const p = fixture(name);
  return analyzeDomainParams(fs.readFileSync(p, 'utf-8'), p);
}

const checks = [];
function check(label, ok) {
  checks.push({ label, ok });
}

const kem512 = analyze('ml-kem-512-params.js');
check('ml-kem-512: q/n/k 全部合法 → 0 条', kem512.suspects.length === 0);
check('ml-kem-512: verdict=ok', kem512.verdict === 'ok');

const multiset = analyze('ml-kem-multiset.js');
check('参数集并列(512/768/1024): 0 条', multiset.suspects.length === 0);

const loops = analyze('ml-kem-loop-vars.js');
check('注释/循环变量/派生式: 0 条', loops.suspects.length === 0);
const loopSrc = fs.readFileSync(fixture('ml-kem-loop-vars.js'), 'utf-8');
check('该夹具确实触发了查表（候选非空）', inferAlgorithmCandidates(fixture('ml-kem-loop-vars.js'), loopSrc).length > 0);

const bad = analyze('ml-kem-768-bad-value.js');
check('真错值: 必须点名 q=3330', bad.suspects.some((s) => s.param === 'q' && s.value === 3330));
check('真错值: 必须点名 k=5', bad.suspects.some((s) => s.param === 'k' && s.value === 5));
check('真错值: verdict=needs-human-review', bad.verdict === 'needs-human-review');

// 提取器单测：派生式与循环头不得进入常量集
const derived = extractParamConstants('const n = 2 * eta;\nfor (let k = 0; k < 3; k++) {}\n');
check('提取器: 派生式与循环头不产出常量', derived.length === 0);
const literal = extractParamConstants('const P = { q: 3329, k: 3 };\n');
check('提取器: 字面量仍能提取', literal.length === 2);

let failed = 0;
for (const c of checks) {
  if (!c.ok) failed++;
  console.log(`${c.ok ? 'ok  ' : 'FAIL'}  ${c.label}`);
}
console.log(`\n${checks.length - failed}/${checks.length} passed`);
process.exit(failed === 0 ? 0 : 1);
