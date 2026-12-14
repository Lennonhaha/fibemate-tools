'use strict';
/*
 * domain-params.js — 类 9：参数/域错误检测（启发式）
 *
 * 定位：只在「文件名或源码出现标准算法标识」时才查表，标记「需人工核验」而非判定违规。
 *
 * 2026-12-09 修复（误报）：
 *   1. 补 ml-kem-512 / ml-dsa-44 / ml-dsa-87：原表只有 768/1024/65，导致同族其它参数集必然被判错；
 *   2. 参数集文件里 512/768/1024 并列是正常写法，故按「族内并集」校验，而不是把整文件锁成单一参数集；
 *   3. 常量提取改扫掩码源码（注释/字符串已置空），注释里的示例参数不再触发；
 *   4. 只接受「值到表达式末尾」的常量（`k: 2,` / `q = 3329;`），`const n = 2 * eta` 这类派生式不匹配；
 *   5. 跳过 <= 1 的值与 for 循环头，循环变量 k=0 不再误报。
 */
const { maskSource } = require('./ast-scanner');

// FIPS 203 / 204 / 205 参数（仅收录本检测器校验的常量名）
const NIST_PARAMS = {
  'ml-kem-512':  { q: 3329,    n: 256, k: 2 },
  'ml-kem-768':  { q: 3329,    n: 256, k: 3 },
  'ml-kem-1024': { q: 3329,    n: 256, k: 4 },
  'ml-dsa-44':   { q: 8380417, n: 256, k: 4, d: 13 },
  'ml-dsa-65':   { q: 8380417, n: 256, k: 6, d: 13 },
  'ml-dsa-87':   { q: 8380417, n: 256, k: 8, d: 13 },
  'slh-dsa-sha2-128f': { n: 16, h: 66, d: 22 },
  'slh-dsa-sha2-128s': { n: 16, h: 63, d: 7 },
};

const FAMILIES = {
  'ml-kem':  ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'],
  'ml-dsa':  ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'],
  'slh-dsa': ['slh-dsa-sha2-128f', 'slh-dsa-sha2-128s'],
};
const FAMILY_OF = {};
for (const [family, keys] of Object.entries(FAMILIES)) {
  for (const k of keys) FAMILY_OF[k] = family;
}

const ALGO_HINTS = [
  { key: 'ml-kem-512',        re: /ml[-_]?kem[-_]?512/i },
  { key: 'ml-kem-768',        re: /ml[-_]?kem[-_]?768/i },
  { key: 'ml-kem-1024',       re: /ml[-_]?kem[-_]?1024/i },
  { key: 'ml-dsa-44',         re: /ml[-_]?dsa[-_]?44/i },
  { key: 'ml-dsa-65',         re: /ml[-_]?dsa[-_]?65/i },
  { key: 'ml-dsa-87',         re: /ml[-_]?dsa[-_]?87/i },
  { key: 'slh-dsa-sha2-128f', re: /slh[-_]?dsa[-_]?sha2[-_]?128f/i },
  { key: 'slh-dsa-sha2-128s', re: /slh[-_]?dsa[-_]?sha2[-_]?128s/i },
];

// 只在出现这些赋值名时才纳入查表（避免把任意数字当参数）
const PARAM_NAMES = ['q', 'n', 'k', 'h', 'd'];

function basename(p) {
  return String(p || '').split(/[\\/]/).pop();
}

// 返回候选算法列表：
//   - 文件名命中 → 只认该参数集（最强信号）
//   - 否则看源码里的算法标识：单一 → 该参数集；同族多个 → 族内全部（参数集并列文件）
//   - 跨族多个 / 无 → 不查表（宁可不报，也不拿错表校验）
function inferAlgorithmCandidates(filename, source) {
  const base = basename(filename);
  for (const h of ALGO_HINTS) {
    if (h.re.test(base)) return [h.key];
  }
  const hay = String(source || '');
  const hits = [];
  for (const h of ALGO_HINTS) {
    if (h.re.test(hay)) hits.push(h.key);
  }
  const uniq = [...new Set(hits)];
  if (uniq.length === 1) return uniq;
  if (uniq.length > 1) {
    const families = [...new Set(uniq.map((k) => FAMILY_OF[k]).filter(Boolean))];
    if (families.length === 1) return FAMILIES[families[0]];
  }
  return [];
}

// 向后兼容：返回单一算法 key 或 null
function inferAlgorithm(filename, source) {
  const c = inferAlgorithmCandidates(filename, source);
  return c.length === 1 ? c[0] : null;
}

// 扫描 `name: <int>` / `name = <int>`，要求数字后是表达式终止符
function extractParamConstants(source) {
  const masked = maskSource(String(source || ''));
  const lines = masked.split('\n');
  const hits = [];
  const paramRe = new RegExp('\\b(' + PARAM_NAMES.join('|') + ')\\s*[:=]\\s*([0-9]+)\\s*(?=[,;}\\)\\]]|$)', 'g');
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li];
    if (/\bfor\s*\(/.test(line)) continue; // 循环头里的 k=0 不是参数
    let m;
    while ((m = paramRe.exec(line))) {
      const value = parseInt(m[2], 10);
      if (value <= 1) continue; // 密码学参数不会是 0/1（初始化与累加器）
      hits.push({ name: m[1], value, line: li + 1, snippet: line.trim() });
    }
  }
  return hits;
}

function isKnownConstantFor(candidates, name, value) {
  let sawName = false;
  for (const key of candidates) {
    const params = NIST_PARAMS[key];
    if (!params || !(name in params)) continue;
    sawName = true;
    if (params[name] === value) return true;
  }
  return !sawName; // 候选表里没有这个参数名 → 不报（保守）
}

function describeCandidates(candidates) {
  return candidates.length === 1 ? candidates[0] : candidates.join('/');
}

function analyzeDomainParams(source, filename) {
  const candidates = inferAlgorithmCandidates(filename, source);
  const suspects = [];
  if (candidates.length === 0) {
    return { file: filename, suspects, verdict: 'ok' };
  }
  const constants = extractParamConstants(source);
  for (const c of constants) {
    if (!isKnownConstantFor(candidates, c.name, c.value)) {
      suspects.push({
        file: filename,
        line: c.line,
        param: c.name,
        value: c.value,
        note: `疑似参数错误: ${c.name}=${c.value} 不在 ${describeCandidates(candidates)} 的 NIST 白名单中`,
      });
    }
  }
  return {
    file: filename,
    suspects,
    verdict: suspects.length ? 'needs-human-review' : 'ok',
  };
}

module.exports = {
  analyzeDomainParams,
  NIST_PARAMS,
  inferAlgorithm,
  inferAlgorithmCandidates,
  extractParamConstants,
};
