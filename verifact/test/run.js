'use strict';
// SPDX-License-Identifier: Apache-2.0

const assert = require('assert');
const path = require('path');
const fs = require('fs');

const { compilePatterns } = require('../src/core/walk');
const { extractClaims, contextKey } = require('../src/core/claims');
const { buildDispositionScopes, DispositionError } = require('../src/core/dispositions');
const { collectArtifacts, buildIndex } = require('../src/core/artifacts');
const { resolveClaim, isWeakEvidence } = require('../src/core/resolve');
const { lintDoc } = require('../src/core/lint');
const { loadConfig, buildModules } = require('../src/config');
const engine = require('../src/engine');
const { diffRuns } = require('../src/history');
const { compareValues, valueFromString, mkValue, mkRatio } = require('../src/core/normalize');

const FIX = path.join(__dirname, 'fixtures');
const MODULES = buildModules(['ML-KEM-768', 'SM2']);

const tests = [];
function test(name, fn) { tests.push({ name, fn }); }

function read(rel) { return fs.readFileSync(path.join(FIX, rel), 'utf8'); }

// ---------- 弱证据：量纲不可比（fibemate-tools#228）----------

// 2026-11-26 实测：docs/deploy-evidence/2d1e75c.md:70 的 `168.2ms`（dim=time）
// 被绑到 tools/cars-scorecard.json 的 `max_score = 100`（dim=null），score 0.475
// 过了 minScore 0.45 → 判 drift。旧判据只拦「无单位小整数 ≤ 50」，100 从缝里过。
test('弱证据: 有量纲 vs 无量纲 一律不可比，与数值大小无关', () => {
  assert.strictEqual(isWeakEvidence(mkValue('168.2', 'ms'), mkValue('100', null)), true,
    '168.2ms(dim=time) 对 max_score=100(dim=null) 必须判弱证据');
  assert.strictEqual(isWeakEvidence(mkValue('100', null), mkValue('168.2', 'ms')), true,
    '反向也必须判弱证据（对称）');
});

test('弱证据: 原例 23957ms vs usageCount=1 仍然丢弃', () => {
  assert.strictEqual(isWeakEvidence(mkValue('23957', 'ms'), mkValue('1', null)), true);
});

test('弱证据: 同量纲跨单位不算弱证据（78.5ms vs 78500us 仍可核验）', () => {
  assert.strictEqual(isWeakEvidence(mkValue('78.5', 'ms'), mkValue('78500', 'us')), false,
    '两侧 dim 都是 time，必须允许比较');
  assert.strictEqual(isWeakEvidence(mkValue('168.2', 'ms'), mkValue('141', 'ms')), false);
});

test('弱证据: 量纲不同（time vs size）也不可比', () => {
  assert.strictEqual(isWeakEvidence(mkValue('168.2', 'ms'), mkValue('1024', 'kb')), true);
});

test('绑定: 量纲判据生效后 168.2ms 不再被绑到 max_score，也不判 drift', () => {
  const entry = {
    source: 'tools/cars-scorecard.json', path: 'max_score', keyTokens: ['max', 'score'], primaryToken: 'score',
    module: null, value: mkValue('100', null), raw: '100'
  };
  const byToken = new Map([['max', [entry]], ['p95', [entry]], ['score', [entry]]]);
  const index = { byToken, presence: [], entries: [entry], fileLines: new Map() };
  const claim = {
    kind: 'measure', key: 'p95-ms-max', keyTokens: ['p95', 'ms', 'max'], primaryToken: 'max',
    module: null, value: mkValue('168.2', 'ms')
  };
  const res = resolveClaim(claim, index, {});
  assert.strictEqual(res.status, 'unbound', '应变 unbound，不是 drift');
  assert.ok(res.weakEvidence >= 1, '应记录到弱证据候选被丢弃');
});

// ---------- key 抽取：上下文不跨子句（fibemate-tools#228）----------

const TWO_DEVICE_LINE = '- Twenty-run timing for 009: p95 **156.1 ms**, max **168.2 ms**; ten-run timing for 007: p95 **141.0 ms**, max **141.0 ms**. Pre-deploy live log samples were 122-164 ms.';

test('抽取: 句界之后的词不进入前一句的 key（不含 ten / pre / deploy）', () => {
  const claims = extractClaims(TWO_DEVICE_LINE + '\n', 'acc.md', { modules: [], dispositions: false });
  const keys = claims.map((c) => c.key);
  const allTokens = claims.reduce((acc, c) => acc.concat(c.keyTokens), []);
  for (const bad of ['ten', 'pre', 'deploy']) {
    assert.ok(allTokens.indexOf(bad) < 0, `keyTokens 不应含 ${bad}（实际 ${JSON.stringify(allTokens)}，keys ${JSON.stringify(keys)}）`);
  }
  const first = claims.find((c) => c.value.raw === '156.1ms');
  assert.ok(first, '应抽出 156.1ms 这条');
  assert.strictEqual(first.primaryToken, 'p95', '009 的 p95 指标名不应被后文的 max 顶掉');
});

test('抽取: 十进制小数点不算句界（168.2 不被切断）', () => {
  const ctx = contextKey('p95 168.2 ms', 9, 15, 'ms');
  assert.ok(ctx.keyTokens.indexOf('p95') >= 0, '小数点前的 p95 必须留在上下文里');
});

test('抽取: 分号是句界（后半句的指标名不粘进前半句）', () => {
  const before = contextKey('a: p95 156.1 ms, max 168.2 ms; ten-run timing', 29, 35, 'ms');
  assert.ok(before.keyTokens.indexOf('ten') < 0, 'ten 来自分号之后，不该进 key');
});

test('绑定: 单 token 产出物只在主词命中时可比较（31/36 不再被绑成 drift）', () => {
  const entry = {
    source: 'scripts/hooks/forbidden-literals.txt', path: 'scripts/hooks/forbidden-literals.txt#L14#tvla',
    keyTokens: ['tvla'], primaryToken: 'tvla', module: null, value: mkRatio('36', '36'), raw: '36/36'
  };
  const byToken = new Map([['tvla', [entry]]]);
  const index = { byToken, presence: [], entries: [entry], fileLines: new Map() };
  const claim = {
    kind: 'measure', key: 'tvla-side-channel-test-status-algos',
    keyTokens: ['tvla', 'side', 'channel', 'test', 'status', 'algos'], primaryToken: 'algos',
    module: null, value: mkRatio('31', '36')
  };
  const res = resolveClaim(claim, index, {});
  assert.notStrictEqual(res.status, 'drift', '单 token 产出物 + 主词不命中 → 不许判漂移');
  assert.ok(res.weakEvidence >= 1, '应记到弱证据');
});

test('绑定: 单 token 产出物在主语命中时仍然可比较（coverage 99.1）', () => {
  const entry = {
    source: 'a.json', path: 'coverage', keyTokens: ['coverage'], primaryToken: 'coverage',
    module: null, value: mkValue('99.1', null), raw: '99.1'
  };
  const byToken = new Map([['coverage', [entry]]]);
  const index = { byToken, presence: [], entries: [entry], fileLines: new Map() };
  const claim = { kind: 'measure', key: 'coverage', keyTokens: ['coverage'], primaryToken: 'coverage', module: null, value: mkValue('99.1', null) };
  const res = resolveClaim(claim, index, {});
  assert.strictEqual(res.status, 'verified', '主词命中时必须还能核验通过');
});

// ---------- 单位测试 ----------

test('normalize: 单位换算后等价 (78.5ms === 78500000ns)', () => {
  const cmp = compareValues(mkValue('78.5', 'ms'), mkValue('78500000', 'ns'), {});
  assert.strictEqual(cmp.equal, true, '应判定相等');
  assert.strictEqual(cmp.comparable, true, '应可跨单位比较');
});

test('normalize: 比率相等判定', () => {
  const cmp = compareValues(mkRatio('10,000', '10,000'), mkRatio('10000', '10000'), {});
  assert.strictEqual(cmp.equal, true);
  const bad = compareValues(mkRatio('9999', '10000'), mkRatio('10000', '10000'), {});
  assert.strictEqual(bad.equal, false);
});

test('walk: glob 编译支持 ** 与 *', () => {
  const re = compilePatterns(['**/*.md']);
  assert.ok(re[0].test('a/b/c.md'));
  assert.ok(!re[0].test('a/b/c.txt'));
});

// ---------- 抽取 ----------

test('claims: 从表格行抽出比率声明并识别模块', () => {
  const claims = extractClaims(read('docs/report.md'), 'docs/report.md', { modules: MODULES });
  const kat = claims.find((c) => c.key === 'kat');
  assert.ok(kat, '应抽到 KAT 声明，实际 keys=' + claims.map((c) => c.key).join(','));
  assert.strictEqual(kat.kind, 'ratio');
  assert.strictEqual(kat.value.numerator, 10000);
  assert.strictEqual(kat.module, 'ML-KEM-768');
});

test('claims: kv 型声明抽出单位', () => {
  const claims = extractClaims(read('docs/report.md'), 'docs/report.md', { modules: MODULES });
  const p95 = claims.find((c) => c.key === 'p95');
  assert.ok(p95, '应抽到 p95');
  assert.strictEqual(p95.value.number, 78.5);
  assert.strictEqual(p95.value.unit, 'ms');
  const cov = claims.find((c) => c.key === 'coverage');
  assert.ok(cov, '应抽到 coverage');
  assert.strictEqual(cov.value.number, 99.1);
});

test('claims: 引用型声明抽出 TSR 编号', () => {
  const claims = extractClaims(read('docs/report.md'), 'docs/report.md', { modules: MODULES });
  const refs = claims.filter((c) => c.kind === 'ref' && c.subtype === 'tsr');
  assert.strictEqual(refs.length, 2, '应有两条 TSR 引用');
  assert.deepStrictEqual(refs.map((r) => r.value.ref), ['lg-069', 'lg-999']);
});

test('claims: 良好样例零 finding（不误报优先）', () => {
  const text = read('docs/good.md');
  const claims = extractClaims(text, 'docs/good.md', { modules: MODULES });
  assert.strictEqual(claims.length, 0, '干净文本必须零声明，实际：' + JSON.stringify(claims.map((c) => c.id)));
  const lint = lintDoc(text, 'docs/good.md', {});
  assert.strictEqual(lint.length, 0, '干净文本必须零用语线索');
});

test('claims: 前一个单元格的单位不污染键（48 µs 不会把下一格变成 keygen-s）', () => {
  const text = [
    '| 操作 | C Native | 纯 JS |',
    '|---|---|---|',
    '| keygen | 48 µs | 0.522 ms |'
  ].join('\n');
  const claims = extractClaims(text, 'docs/a.md', { modules: MODULES });
  const c = claims.find((x) => String(x.value.raw).indexOf('0.522') === 0);
  assert.ok(c, '应抽到 0.522ms');
  assert.strictEqual(c.key, 'keygen', '键不应带上前一格的单位后缀，实际=' + c.key);
});

test('claims: 键里本来就有的单位不被误剔（控制项）', () => {
  const text = '| keygen ms | 0.52 ms |';
  const claims = extractClaims(text, 'docs/a.md', { modules: MODULES });
  const c = claims.find((x) => String(x.value.raw).indexOf('0.52') === 0);
  assert.ok(c, '应抽到 0.52ms');
  assert.ok(c.keyTokens.indexOf('ms') >= 0, '“keygen ms”是键的一部分，不应被当作外来单位剔掉');
});

test('claims: 行号准确（代码块/链接清洗后不漂移）', () => {
  const text = read('docs/report.md');
  const claims = extractClaims(text, 'docs/report.md', { modules: MODULES });
  const kat = claims.find((c) => c.key === 'kat');
  const lines = text.split(/\r?\n/);
  assert.ok(kat.line >= 1 && kat.line <= lines.length);
  assert.ok(/KAT 10,000\/10,000/.test(lines[kat.line - 1]), '行号应对到真实原文行；实际行内容=' + lines[kat.line - 1]);
});

// ---------- 产出物 ----------

test('artifacts: JSON 字符串叶子被拆成可比对子条目', () => {
  const arts = collectArtifacts({
    __cwd: FIX,
    artifacts: { roots: ['artifacts'], exclude: ['**/node_modules/**'], maxDepth: 8, maxFileBytes: 1e6, maxFiles: 500 }
  }, MODULES);
  const paths = arts.entries.map((e) => e.path);
  assert.ok(paths.indexOf('ml_kem_768.verification#kat') >= 0, '应有 #kat 子条目；实际=' + paths.join(','));
  assert.ok(paths.indexOf('latency.p95_ms') >= 0);
  assert.ok(paths.indexOf('coverage') >= 0);
  assert.ok(paths.indexOf('cross_validation') >= 0);
  assert.ok(arts.presence.some((p) => p.indexOf('lg-069') >= 0), '存在性名录应包含 tsr 文件');
});

// ---------- 解析 ----------

test('resolve: 已核验 / 漂移 / 引用存在 / 引用缺失 / 未绑定 五态可达', () => {
  const arts = collectArtifacts({
    __cwd: FIX,
    artifacts: { roots: ['artifacts'], exclude: ['**/node_modules/**'], maxDepth: 8, maxFileBytes: 1e6, maxFiles: 500 }
  }, MODULES);
  const index = buildIndex(arts);
  const claims = extractClaims(read('docs/report.md'), 'docs/report.md', { modules: MODULES });

  const byKey = (k) => claims.find((c) => c.key === k);
  const rCov = resolveClaim(byKey('coverage'), index, { minScore: 0.45 });
  assert.strictEqual(rCov.status, 'verified', 'coverage 应已核验');

  const rP95 = resolveClaim(byKey('p95'), index, { minScore: 0.45 });
  assert.strictEqual(rP95.status, 'drift', 'p95 应为漂移（文档 78.5 vs 产出物 81.2）');

  const refs = claims.filter((c) => c.kind === 'ref' && c.subtype === 'tsr');
  assert.strictEqual(resolveClaim(refs[0], index, { minScore: 0.45 }).status, 'ref-found');
  assert.strictEqual(resolveClaim(refs[1], index, { minScore: 0.45 }).status, 'ref-missing');

  const size = claims.find((c) => c.value.unit === 'bytes');
  if (size) {
    assert.strictEqual(resolveClaim(size, index, { minScore: 0.45 }).status, 'drift', 'SIZE 1,024 bytes 应对上 signature_bytes=80 → 漂移');
  }
});

// ---------- 用语 ----------

test('lint: 抓到绝对化主张与禁用词', () => {
  const lint = lintDoc(read('docs/report.md'), 'docs/report.md', {});
  assert.ok(lint.some((f) => f.ruleId === 'V-A001' && f.severity === 'high'), '应抓到「全球首个」');
  assert.ok(lint.some((f) => f.ruleId === 'V-S001'), '应抓到禁用词');
  assert.ok(lint.every((f) => !/```/.test(f.sentence)), '代码块不应计入');
});

test('lint: 表格单元格内成对引号包裹的命中词降级为 low（证伪表引文）', () => {
  const text = '| 人工确认 | 机器门禁结果 |\n|---|---|\n| 「钉 SHA，20 分钟零风险」 | 实际是 npm/pip install 未钉哈希 |\n';
  const hit = lintDoc(text, 'docs/audit.md', {}).find((f) => f.ruleId === 'V-A002');
  assert.ok(hit, '应命中 V-A002');
  assert.strictEqual(hit.severity, 'low');
  assert.strictEqual(hit.baseSeverity, 'high');
  assert.strictEqual(hit.quoted, true);
  assert.strictEqual(hit.downgraded, true);
});

test('lint: 无引号的真断言仍是 high（负控）', () => {
  const hit = lintDoc('本方案零风险，可直接部署。', 'docs/x.md', {}).find((f) => f.ruleId === 'V-A002');
  assert.ok(hit);
  assert.strictEqual(hit.severity, 'high');
  assert.strictEqual(hit.downgraded, false);
});

test('lint: 引号在命中词之前已闭合，不算引用（负控）', () => {
  const text = '| 「零风险」是过去说法，如今绝对安全 |\n';
  const hit = lintDoc(text, 'docs/x.md', {}).find((f) => f.ruleId === 'V-A002' && f.matched === '绝对安全');
  assert.ok(hit);
  assert.strictEqual(hit.severity, 'high');
  assert.strictEqual(hit.quoted, false);
});

test('lint: 非表格行里引号早已闭合，命中词在引号外仍是 high（负控）', () => {
  const hit = lintDoc('他说「你好」，我们绝对安全。', 'docs/x.md', {}).find((f) => f.ruleId === 'V-A002');
  assert.ok(hit);
  assert.strictEqual(hit.severity, 'high');
});

test('lint: 单元格内转义竖线不截断引号探测', () => {
  const text = '| 「零风险 \\| 说明」 |\n';
  const hit = lintDoc(text, 'docs/x.md', {}).find((f) => f.ruleId === 'V-A002');
  assert.ok(hit);
  assert.strictEqual(hit.severity, 'low');
  assert.strictEqual(hit.quoted, true);
});

test('lint: 否定语境降级不受影响（回归）', () => {
  const hit = lintDoc('这并非零风险，边界条件见报告。', 'docs/x.md', {}).find((f) => f.ruleId === 'V-A002');
  assert.ok(hit);
  assert.strictEqual(hit.severity, 'low');
  assert.strictEqual(hit.downgraded, true);
});

// ---------- 服务层端到端 ----------

test('engine: 端到端跑通并给出门禁结果', async () => {
  const cfg = loadConfig({
    cwd: FIX,
    overrides: {
      docs: { roots: ['docs'], exclude: ['**/node_modules/**'], maxFiles: 200 },
      artifacts: { roots: ['artifacts'], exclude: ['**/node_modules/**'], maxFiles: 500 },
      modules: ['ML-KEM-768', 'SM2'],
      cache: { enabled: false },
      gate: { failOn: 'drift' }
    }
  });
  const report = await engine.run(cfg, {});
  assert.ok(report.counts.claims > 0, '应有声明');
  assert.ok(report.counts.verified >= 1, '应有已核验项');
  assert.strictEqual(report.counts.drift >= 1, true, 'p95 应判漂移');
  assert.strictEqual(report.gate.failed, true, '存在 drift 时门禁应失败');
  assert.strictEqual(report.schema, 'verifact-report/2');

  const soft = await engine.run(Object.assign({}, cfg, { gate: { failOn: 'none' } }), {});
  assert.strictEqual(soft.gate.failed, false, 'policy=none 时不应失败');
});

test('history.diff: 识别新增 / 消除的 drift（键为 stableKey）', () => {
  const A = { states: { 'a.md:ratio:kat:aaaaaaaaaaaa': 'drift', 'b.md:kv:p95:bbbbbbbbbbbb': 'verified', 'c.md:ratio:tvla:cccccccccccc': 'verified' } };
  const B = { states: { 'a.md:ratio:kat:aaaaaaaaaaaa': 'verified', 'b.md:kv:p95:bbbbbbbbbbbb': 'drift', 'd.md:count:samples:dddddddddddd': 'drift' } };
  const d = diffRuns(A, B);
  assert.strictEqual(d.newDrift.length, 2, 'p95 由 verified 退化为 drift，samples 新增');
  assert.strictEqual(d.resolvedDrift.length, 1, 'kat 已修复');
  assert.strictEqual(d.resolvedDrift[0].key, 'a.md:ratio:kat:aaaaaaaaaaaa');
  assert.strictEqual(d.lostVerified.length, 2, 'p95 与 tvla 都不再 verified');
});

test('config: 缺 docs.roots 立即失败', () => {
  let threw = false;
  try {
    loadConfig({ cwd: FIX, configPath: 'does-not-exist.json', overrides: { docs: { roots: [] } } });
  } catch (e) {
    threw = e.code === 'config_error';
  }
  assert.strictEqual(threw, true, '应抛 config_error');
});

test('gate: review 策略把未绑定也算失败', () => {
  const nonePolicy = engine.evaluateGate({ drift: 0, ambiguous: 0, unbound: 3, refMissing: 0 }, 'none');
  assert.strictEqual(nonePolicy.failed, false);
  const review = engine.evaluateGate({ drift: 0, ambiguous: 0, unbound: 3, refMissing: 0 }, 'review');
  assert.strictEqual(review.failed, true);
});

// ---------- loc 行数核验 ----------

test('claims: loc 行数声明抽取（过滤「第N行」与过小数值）', () => {
  const text = [
    '| **ML-KEM-768** | FIPS 203 | 自研纯 JS（654 行） | 恒定时间硬化参考实现 |',
    '细节见第 45 行的定义。',
    '这段共 5 行注释。'
  ].join('\n');
  const claims = extractClaims(text, 'docs/a.md', { modules: MODULES });
  const locs = claims.filter((c) => c.kind === 'loc');
  assert.strictEqual(locs.length, 1, '应只抽 1 条 loc，实际=' + JSON.stringify(claims.map((c) => c.kind + ':' + c.value.raw)));
  assert.strictEqual(locs[0].value.number, 654);
  assert.ok(/ML-KEM-768/.test(locs[0].locPrefix), 'locPrefix 应含数字前的文件名上下文');
});

test('resolve: loc 行数核验 verified / drift / ambiguous / unbound 四态', () => {
  const mk = (num, prefix) => ({
    kind: 'loc', key: 'js', keyTokens: ['js'], file: 'docs/a.md', line: 1,
    value: { type: 'scalar', raw: num + ' 行', number: num, unit: '行', dim: 'loc', base: num },
    locPrefix: prefix
  });
  // 真实案例：fibemate-core README 称 654 行，实测 841 行
  const index = { fileLines: [['src/kem/ml-kem-768.js', 841]] };
  const drift = resolveClaim(mk(654, '| **ML-KEM-768** | FIPS 203 | 自研纯 JS（'), index, {});
  assert.strictEqual(drift.status, 'drift', '654 vs 841 应判漂移');
  assert.strictEqual(drift.best.value.number, 841);

  const ok = resolveClaim(mk(820, 'ml-kem-768.js 自研纯 JS（'), index, {});
  assert.strictEqual(ok.status, 'verified', '820 vs 841 在 ±5% 容差内应核验通过');

  const ub = resolveClaim(mk(654, '自研纯 JS 实现（'), index, {});
  assert.strictEqual(ub.status, 'unbound', '窗口内无文件名主干应未绑定');

  const idx2 = { fileLines: [['a/kyber-core.js', 100], ['b/kyber-core.js', 200]] };
  const amb = resolveClaim(mk(500, 'kyber-core.js 实现（'), idx2, {});
  assert.strictEqual(amb.status, 'ambiguous', '两个候选都不符应判歧义');
});

test('resolve: loc 远距离提及不绑定（防误报）', () => {
  const mk = (num, prefix) => ({
    kind: 'loc', key: 'js', keyTokens: ['js'], file: 'docs/a.md', line: 1,
    value: { type: 'scalar', raw: num + ' 行', number: num, unit: '行', dim: 'loc', base: num },
    locPrefix: prefix
  });
  // 文件名距数字超过 60 个有效字符 → 不绑
  // 注：距离在 squash 后的串上度量（CJK 不参与），故用 ASCII 填充构造距离
  const far = 'ml-kem-768.js ' + 'x'.repeat(70) + ' end';
  const index = { fileLines: [['src/kem/ml-kem-768.js', 841]] };
  const r = resolveClaim(mk(654, far), index, {});
  assert.strictEqual(r.status, 'unbound', '距数字太远的文件名不应绑定，实际=' + r.status);
});

// ---------- 跨文档互证 ----------

test('crossDoc: 同键不同值聚类，通用键 / 短键 / 单文件过滤', () => {
  const { crossDocCheck } = require('../src/core/crossdoc');
  const mkScalar = (file, key, num, dim) => ({
    kind: 'kv', file, line: 1, key, keyTokens: [key], module: 'M',
    value: { type: 'scalar', raw: String(num), number: num, dim: dim || null, base: num }
  });
  const out = crossDocCheck([
    // p95 两文档差 48.65 倍 → warn
    mkScalar('a.md', 'p95', 204.97, 'time'),
    mkScalar('b.md', 'p95', 9971.14, 'time'),
    // 同值不聚类
    mkScalar('c.md', 'kat', 10000),
    mkScalar('d.md', 'kat', 10000),
    // 通用键 max 过滤
    mkScalar('e.md', 'max', 1),
    mkScalar('f.md', 'max', 999),
    // 单字符键 q 过滤
    mkScalar('g.md', 'q', 3329),
    mkScalar('h.md', 'q', 8380417),
    // 同一文件内的两个值不聚类
    mkScalar('i.md', 'wns', 9.755, 'time'),
    mkScalar('i.md', 'wns', 0.204, 'time'),
    // 小倍数差 → info
    mkScalar('j.md', 'latency', 100, 'time'),
    mkScalar('k.md', 'latency', 150, 'time')
  ], { warnRatio: 10 });
  const keys = out.map((g) => g.key);
  const p95 = out.find((g) => g.key === 'p95');
  assert.ok(p95, 'p95 簇应存在；实际 keys=' + keys.join(','));
  assert.strictEqual(p95.severity, 'warn');
  assert.strictEqual(p95.distinctValues, 2);
  assert.strictEqual(out.find((g) => g.key === 'latency').severity, 'info', '1.5 倍差应只记 info');
  assert.ok(keys.indexOf('kat') < 0, '同值不聚类');
  assert.ok(keys.indexOf('max') < 0, '通用键应过滤');
  assert.ok(keys.indexOf('q') < 0, '单字符键应过滤');
  assert.ok(keys.indexOf('wns') < 0, '单文件不聚类');
});

// ---------- 配置基准目录 / deny ----------

test('config: 相对 root 以配置文件目录为基准，不随 cwd 漂移', () => {
  const os = require('os');
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'verifact-base-'));
  const cfgDir = path.join(base, 'cfg');
  const docDir = path.join(base, 'docroot');
  fs.mkdirSync(cfgDir, { recursive: true });
  fs.mkdirSync(docDir, { recursive: true });
  fs.writeFileSync(path.join(docDir, 'a.md'), '# a\n', 'utf8');
  const cfgFile = path.join(cfgDir, 'verifact.json');
  fs.writeFileSync(cfgFile, JSON.stringify({ docs: { roots: ['../docroot'] }, artifacts: { roots: ['../docroot'] } }), 'utf8');

  // 故意从一个与配置无关的 cwd 加载
  const cfg = loadConfig({ cwd: FIX, configPath: cfgFile });
  assert.strictEqual(cfg.__baseDir, cfgDir, '__baseDir 应是配置文件目录');
  const listed = engine.listDocFiles(cfg);
  assert.strictEqual(listed.files.length, 1, 'root 应解析到 ../docroot，实际=' + JSON.stringify(listed.files.map((f) => f.full)));
  assert.deepStrictEqual(listed.missing, [], '不应有落空的 root');
  fs.rmSync(base, { recursive: true, force: true });
});

test('deny: 命中 file+key 改为拒绑，仍留在声明总数里且不进门禁', async () => {
  const cfg = loadConfig({
    cwd: FIX,
    overrides: {
      docs: { roots: ['docs'], exclude: ['**/node_modules/**'], maxFiles: 200 },
      artifacts: { roots: ['artifacts'], exclude: ['**/node_modules/**'], maxFiles: 500 },
      modules: ['ML-KEM-768', 'SM2'],
      cache: { enabled: false },
      gate: { failOn: 'drift' },
      ignore: [],
      deny: [{ file: '**/docs/report.md', key: 'p95', kind: 'kv', note: '测试：该行绑错了产出物' }]
    }
  });
  const report = await engine.run(cfg, {});
  const p95 = report.claims.find((c) => c.key === 'p95');
  assert.ok(p95, '声明应仍存在');
  assert.strictEqual(p95.status, 'denied', '应判 denied，实际=' + p95.status);
  assert.ok(/绑错了产出物/.test(p95.note), 'note 应带出理由，实际=' + p95.note);
  assert.strictEqual(report.counts.denied >= 1, true, '应有 denied 计数');
  assert.strictEqual(report.claims.some((c) => c.status === 'drift' && c.key === 'p95'), false, 'p95 不应再算 drift');
});


test('reference: 标准编号单列计数，不进判定也不进覆盖率分母', async () => {
  const root = tmpProject({
    'doc.md': [
      '# 合规',
      '- 遵循 NIST FIPS 203/205 标准',
      '当前实现 keygen = 103µs'
    ].join('\n')
  });
  const report = await engine.run(dispConfig(root), {});
  const ref = report.claims.find((c) => c.status === 'reference');
  assert.ok(ref, '应有 status=reference 的声明，实际=' + JSON.stringify(report.claims.map((c) => [c.key, c.status])));
  assert.ok(/standard-prefix/.test(ref.note), 'note 应带原因，实际=' + ref.note);
  assert.strictEqual(report.counts.standardRefs, 1, '应计数 1 条标准编号，实际=' + report.counts.standardRefs);
  assert.strictEqual(report.counts.claims, 1, '只有 keygen 进入判定，实际=' + report.counts.claims);
  assert.strictEqual(report.counts.codeArtifactClaims, 1, '分母不应包含标准编号');
  assert.strictEqual(report.counts.allJudgedClaims, 1, '受判总数也不应包含标准编号');
  assert.strictEqual(report.counts.drift, 0, '不得产生漂移');
  // 报告的书面输出要能看到这一条，否则就是「静默删掉」
  const text = require('../bin/verifact').renderText(report, 3);
  assert.ok(/标准编号\s+1/.test(text), '报告应单列标准编号条数，实际=\n' + text);
  fs.rmSync(root, { recursive: true, force: true });
});

// ---------- ignore 必须带 why（2026-10-26） ----------

test('ignore: 缺 why 直接是配置致命错（不降级、不补默认值）', () => {
  let threw = null;
  try {
    loadConfig({ cwd: FIX, overrides: { docs: { roots: ['.'] }, ignore: [{ file: '**/a.md', key: 'k' }] } });
  } catch (e) { threw = e; }
  assert.ok(threw, '应当报错，但没有');
  assert.strictEqual(threw.code, 'config_error', '错误码应为 config_error，实际=' + threw.code);
  assert.ok(/缺少可读的 why/.test(JSON.stringify(threw.details)), '应指出缺 why，实际=' + JSON.stringify(threw.details));
});

test('ignore: 只写 note 不写 why 也不放行（字段已改名）', () => {
  let threw = null;
  try {
    loadConfig({ cwd: FIX, overrides: { docs: { roots: ['.'] }, ignore: [{ file: '**/a.md', note: '这一条的理由写得足够长但没有用 why 字段' }] } });
  } catch (e) { threw = e; }
  assert.ok(threw, '应当报错，但没有');
  assert.ok(/仍用 note 而没有 why/.test(JSON.stringify(threw.details)), '应指出字段已改名，实际=' + JSON.stringify(threw.details));
});

test('ignore: why 写占位符（todo / n\/a）不放行', () => {
  let threw = null;
  try {
    loadConfig({ cwd: FIX, overrides: { docs: { roots: ['.'] }, ignore: [{ file: '**/a.md', why: 'TODO' }] } });
  } catch (e) { threw = e; }
  assert.ok(threw, '应当报错，但没有');
  assert.ok(threw.code === 'config_error', '错误码应为 config_error，实际=' + threw.code);
});

test('ignore: 合法的 why 会跟着声明进报告（不只活在配置里）', async () => {
  const root = tmpProject({ 'doc.md': ['# 文档', '全量测试 100/100 通过'].join('\n') });
  const why = '这是 JS 基准表，与硬件 C addon 不同口径，不应互比';
  const cfg = dispConfig(root, { ignore: [{ key: '全量测试', why }] });
  const report = await engine.run(cfg, {});
  const ig = report.claims.find((c) => c.status === 'ignored');
  assert.ok(ig, '应有一条 ignored，实际=' + JSON.stringify(report.claims.map((c) => [c.key, c.status])));
  assert.ok(ig.note.includes(why), 'note 应包含 why，实际=' + ig.note);
  assert.strictEqual(report.counts.ignored, 1);
  fs.rmSync(root, { recursive: true, force: true });
});

test('deny 仍然用 note（本次只收紧 ignore，不改 deny 语义）', () => {
  const cfg = loadConfig({
    cwd: FIX,
    overrides: {
      docs: { roots: ['.'] },
      deny: [{ file: '**/a.md', key: 'k', note: '对照组不能比：这是 liboqs 基线，不是本仓产出物' }]
    }
  });
  assert.strictEqual(cfg.deny.length, 1, 'deny 不应受 ignore 新规影响');
});

// ---------- sealed：哈希存证目录（2026-10-26） ----------

test('sealed: 存证目录的声明单列，不进判定也不进分母', async () => {
  const root = tmpProject({
    'docs/tsa/2026-07-17-lg-gen/lg-readme.md': [
      '# 存证',
      '本次测试 43/43 通过，keygen = 103µs'
    ].join('\n'),
    'docs/normal.md': ['# 普通', '全量测试 100/100 通过'].join('\n')
  });
  const cfg = dispConfig(root, { sealed: ['**/docs/tsa/**'] });
  const report = await engine.run(cfg, {});
  const sealed = report.claims.filter((c) => c.status === 'sealed');
  assert.strictEqual(sealed.length, 2, '存证目录内 2 条声明应全部 sealed，实际=' + JSON.stringify(report.claims.map((c) => [c.file, c.status])));
  assert.ok(sealed.every((c) => /sealed: \*\*\/docs\/tsa\/\*\*/.test(c.note)), 'note 应指出命中的规则');
  assert.strictEqual(report.counts.sealed, 2, 'counts.sealed 应为 2，实际=' + report.counts.sealed);
  assert.strictEqual(report.counts.claims, 1, '只有 normal.md 的 1 条进入判定，实际=' + report.counts.claims);
  assert.strictEqual(report.counts.codeArtifactClaims, 1, '分母不得包含存证声明');
  assert.strictEqual(report.counts.allJudgedClaims, 1, '受判总数也不得包含存证声明');
  assert.strictEqual(report.counts.unbound, 1, '存证声明不得被算成 unbound');
  assert.strictEqual(report.counts.dispositionCounts['code-artifact'], 1, 'code-artifact 桶只应有 1 条');
  const text = require('../bin/verifact').renderText(report, 3);
  assert.ok(/Sealed \(by hash\): 2 条/.test(text), '报告应打印 Sealed (by hash): 2 条，实际=\n' + text);
  fs.rmSync(root, { recursive: true, force: true });
});

test('sealed: 规则零命中时必须告警（写了规则但没生效）', async () => {
  const root = tmpProject({ 'doc.md': ['# 文档', '全量测试 100/100 通过'].join('\n') });
  const cfg = dispConfig(root, { sealed: ['docs/archive/**'] });
  const report = await engine.run(cfg, {});
  assert.deepStrictEqual(report.counts.sealedWarnings.emptyPatterns, ['docs/archive/**'],
    '零命中的规则要被点名，实际=' + JSON.stringify(report.counts.sealedWarnings));
  const text = require('../bin/verifact').renderText(report, 3);
  assert.ok(/sealed 规则未命中任何声明/.test(text), '报告必须有告警行');
  fs.rmSync(root, { recursive: true, force: true });
});

test('sealed: 作者不能用 disposition=sealed 自封存证（只能配置层声明）', () => {
  expectDispositionError(() => buildDispositionScopes('<!-- verifact: disposition=sealed -->\n正文\n'), /未知 disposition/);
});

test('sealed: 配置写成规则对象时直接报错，不允许静默不生效', () => {
  let threw = null;
  try {
    loadConfig({ cwd: FIX, overrides: { docs: { roots: ['.'] }, sealed: [{ file: 'docs/tsa/**' }] } });
  } catch (e) { threw = e; }
  assert.ok(threw, '应当报错，但没有');
  assert.strictEqual(threw.code, 'config_error', '错误码应为 config_error，实际=' + threw.code);
  assert.ok(/sealed 的每一项必须是非空路径 glob 字符串/.test(JSON.stringify(threw.details)), '错误信息应说明原因，实际=' + JSON.stringify(threw.details));
});

// ---------- 处置分类（dispositions，RFC docs/rfc-verifact-dispositions.md） ----------

const os = require('os');

function tmpProject(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'verifact-disp-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return root;
}

function dispConfig(root, extra) {
  return loadConfig({
    cwd: root,
    overrides: Object.assign({
      docs: { roots: ['.'], exclude: ['**/node_modules/**'], maxFiles: 50 },
      artifacts: { roots: ['.'], exclude: ['**/node_modules/**'], maxFiles: 50 },
      modules: ['ML-KEM-768', 'SM2'],
      cache: { enabled: false },
      gate: { failOn: 'drift' },
      ignore: [],
      deny: []
    }, extra || {})
  });
}

function expectDispositionError(fn, pattern) {
  let threw = null;
  try { fn(); } catch (e) { threw = e; }
  assert.ok(threw, '应当抛错，但没有');
  assert.strictEqual(threw.name, 'DispositionError', '错误类型应为 DispositionError，实际=' + threw.name + '：' + threw.message);
  assert.ok(pattern.test(threw.message), '错误信息应匹配 ' + pattern + '，实际=' + threw.message);
}

test('disposition: 区域内声明一次 owner，区域内单条 progress 可以省略 owner', () => {
  const text = [
    '<!-- verifact: begin disposition=progress owner=docs/CHECKLIST.md -->',
    '| 合计 | 199/199 | ✅ |',
    '| 元数据 | 8/10 | <!-- verifact: disposition=progress --> |',
    '<!-- verifact: end -->'
  ].join('\n');
  const scopes = buildDispositionScopes(text, 'docs/a.md');
  const first = scopes.resolve(2);
  assert.strictEqual(first.disposition, 'progress');
  assert.strictEqual(first.source, 'region');
  assert.strictEqual(first.args.owner, 'docs/CHECKLIST.md');
  const second = scopes.resolve(3);
  assert.strictEqual(second.source, 'inline');
  assert.strictEqual(second.args.owner, 'docs/CHECKLIST.md', 'owner 应从区域继承');
});

test('disposition: 区域里的单条声明不能借用区域以外的参数（artifact 不可继承）', () => {
  const text = [
    '<!-- verifact: begin disposition=measured-once artifact=docs/bench.json -->',
    '| keygen | 103µs | <!-- verifact: disposition=measured-once --> |',
    '<!-- verifact: end -->'
  ].join('\n');
  expectDispositionError(() => buildDispositionScopes(text, 'docs/a.md'), /必须声明 artifact=/);
});

test('disposition: progress 缺 owner 必须报错，不允许无主数字', () => {
  expectDispositionError(
    () => buildDispositionScopes('| 合计 | 199/199 | <!-- verifact: disposition=progress -->\n', 'docs/a.md'),
    /progress 必须声明 owner=/
  );
});

test('disposition: 未知取值报错，不退化成默认值', () => {
  expectDispositionError(
    () => buildDispositionScopes('<!-- verifact: begin disposition=narrativ why="typo" -->\n<!-- verifact: end -->\n', 'docs/a.md'),
    /未知 disposition="narrativ"/
  );
});

test('disposition: begin 没有 end 报错（不允许延伸到文件末尾）', () => {
  expectDispositionError(
    () => buildDispositionScopes('<!-- verifact: begin disposition=narrative why="x" -->\n103µs\n', 'docs/a.md'),
    /没有配对的 end/
  );
});

test('disposition: end 没有 begin 报错', () => {
  expectDispositionError(
    () => buildDispositionScopes('103µs\n<!-- verifact: end -->\n', 'docs/a.md'),
    /end 没有对应的 begin/
  );
});

test('disposition: 不允许嵌套不同 disposition', () => {
  const text = [
    '<!-- verifact: begin disposition=progress owner=x.md -->',
    '<!-- verifact: begin disposition=narrative why="y" -->',
    '<!-- verifact: end -->',
    '<!-- verifact: end -->'
  ].join('\n');
  expectDispositionError(() => buildDispositionScopes(text, 'docs/a.md'), /不允许嵌套不同 disposition/);
});

test('disposition: code-artifact 不接受参数（防止用声明伪装成默认值）', () => {
  expectDispositionError(
    () => buildDispositionScopes('<!-- verifact: disposition=code-artifact owner=x.md -->\n', 'docs/a.md'),
    /code-artifact 不接受参数/
  );
});

test('disposition: 引号内的空格保留（why="a b c"）', () => {
  const scopes = buildDispositionScopes('<!-- verifact: disposition=narrative why="LLL and BKZ snapshot" -->\n40 行\n', 'docs/a.md');
  const d = scopes.resolve(2);
  assert.strictEqual(d.disposition, 'narrative');
  assert.strictEqual(d.args.why, 'LLL and BKZ snapshot');
  assert.strictEqual(d.source, 'file');
});

test('disposition: 普通 HTML 注释不被误伤', () => {
  const scopes = buildDispositionScopes('<!-- TODO: 这是普通注释 -->\n103µs\n', 'docs/a.md');
  assert.strictEqual(scopes.hasAny, false);
  assert.strictEqual(scopes.resolve(2).disposition, 'code-artifact');
});

test('disposition: 围栏代码块里的示例声明不生效（不是生效声明）', () => {
  const text = [
    '文档示例：',
    '```markdown',
    '<!-- verifact: begin disposition=external-snapshot source="curl -s https://example.org" -->',
    '- 分数 **8.1 / 10**',
    '<!-- verifact: end -->',
    '```',
    '真实数字 103µs'
  ].join('\n');
  const scopes = buildDispositionScopes(text, 'docs/a.md');
  assert.strictEqual(scopes.hasAny, false, '围栏里的示例不应被算作声明');
  assert.strictEqual(scopes.resolve(7).disposition, 'code-artifact');
});

test('disposition: 围栏代码块里的非法示例不能把整个仓的门禁拖红', () => {
  // 回归：docs/rfc-verifact-dispositions.md 举例未实现的 external-snapshot，旧解析器直接抛错
  const text = [
    '```md',
    '<!-- verifact: begin disposition=narrativ why="typo" -->',
    '```',
    '正文 103µs'
  ].join('\n');
  assert.doesNotThrow(() => buildDispositionScopes(text, 'docs/a.md'));
});

test('disposition: 未闭合围栏按 CommonMark 一直遮到文件末', () => {
  const text = [
    '```markdown',
    '<!-- verifact: disposition=progress -->',
    '| 合计 | 199/199 |'
  ].join('\n');
  const scopes = buildDispositionScopes(text, 'docs/a.md');
  assert.strictEqual(scopes.hasAny, false);
  assert.strictEqual(scopes.resolve(3).disposition, 'code-artifact');
});

test('disposition: 行内代码里的示例声明不生效（RFC 里 `<!-- verifact: ... -->` 这种）', () => {
  const text = [
    '- 逐行扫描时优先匹配 `<!-- verifact: ... -->`;',
    '真实数字 103µs'
  ].join('\n');
  const scopes = buildDispositionScopes(text, 'docs/a.md');
  assert.strictEqual(scopes.hasAny, false);
  assert.strictEqual(scopes.resolve(2).disposition, 'code-artifact');
});

test('disposition: 遮罩不过宽 —— 围栏外的真实声明仍然生效（控制项）', () => {
  const text = [
    '```md',
    '<!-- verifact: disposition=progress -->',
    '```',
    '<!-- verifact: begin disposition=measured-once artifact=log.txt -->',
    'p95 = 78.5ms',
    '<!-- verifact: end -->'
  ].join('\n');
  const scopes = buildDispositionScopes(text, 'docs/a.md');
  assert.strictEqual(scopes.hasAny, true, '真实声明必须仍被识别');
  const d = scopes.resolve(5);
  assert.strictEqual(d.disposition, 'measured-once');
  assert.strictEqual(d.source, 'region');
  assert.strictEqual(d.args.artifact, 'log.txt');
});

test('disposition: 声明过的数字不进判定，只进 disposition 计数（分母分开）', async () => {
  const root = tmpProject({
    'doc.md': [
      '# 实验快照',
      '<!-- verifact: begin disposition=measured-once artifact=log.txt -->',
      'p95 = 78.5ms',
      '<!-- verifact: end -->',
      '当前实现 keygen = 103µs'
    ].join('\n')
  });
  const report = await engine.run(dispConfig(root), {});
  const measured = report.claims.filter((c) => c.disposition === 'measured-once');
  assert.ok(measured.length >= 1, '应有一条被分类的声明，实际 claims=' + JSON.stringify(report.claims.map((c) => [c.key, c.disposition, c.status])));
  assert.ok(measured.every((c) => c.status === 'disposition'), '被分类的声明不应进入判定');
  assert.strictEqual(report.counts.dispositioned >= 1, true, '应有 dispositioned 计数');
  assert.strictEqual(report.counts.dispositionCounts['measured-once'] >= 1, true, '处置分布应含 measured-once');
  assert.strictEqual(report.counts.codeArtifactClaims + report.counts.dispositioned, report.counts.allJudgedClaims, '双分母应自洽');
  assert.strictEqual(report.counts.claims, report.counts.codeArtifactClaims, 'claims 仍等于进入判定的条数');
  fs.rmSync(root, { recursive: true, force: true });
});

test('deny: 被拒绑的声明不落进 code-artifact 桶，报告两个数必须相等（#102）', async () => {
  const root = tmpProject({
    'doc.md': [
      '# 状态',
      '| p95 | 78.5 ms |',
      '当前实现 keygen = 103µs'
    ].join('\n')
  });
  const report = await engine.run(dispConfig(root, {
    deny: [{ file: '**/doc.md', key: 'p95', kind: 'measure', note: '测试：该行绑错了产出物' }]
  }), {});
  const c = report.counts;
  assert.strictEqual(c.denied, 1, '应有一条被拒绑，实际=' + c.denied);
  assert.strictEqual(c.dispositionCounts['code-artifact'], c.claims,
    'code-artifact 桶应等于进入判定的条数，实际桶=' + c.dispositionCounts['code-artifact'] + ' claims=' + c.claims);
  assert.strictEqual(c.codeArtifactClaims, c.claims, '覆盖率分母应与 claims 同源');
  assert.strictEqual(c.allJudgedClaims, c.codeArtifactClaims + c.dispositioned + c.denied,
    '受判总数 = 判定 + 分类 + 拒绑');

  // 报告的书面输出也不允许两个数各说一套：处置分类行与核验率行必须是同一个分母。
  const text = require('../bin/verifact').renderText(report, 3);
  const bucket = text.match(/处置分类\s+code-artifact\s+(\d+)/);
  const denom = text.match(/\(code-artifact (\d+) 条\)/);
  assert.ok(bucket && denom, '报告应同时打印处置分类与分母，实际=\n' + text);
  assert.strictEqual(bucket[1], denom[1],
    '处置分类 code-artifact 与核验率分母必须是同一个数，实际 ' + bucket[1] + ' vs ' + denom[1]);
  fs.rmSync(root, { recursive: true, force: true });
});

test('disposition: 整份文件都不是 code-artifact 时给出文件级警示', async () => {
  const root = tmpProject({
    'all-narrative.md': [
      '<!-- verifact: disposition=narrative why="设计方案，不是产物属性" -->',
      'k = 8, q = 65537'
    ].join('\n'),
    'mixed.md': [
      '<!-- verifact: begin disposition=progress owner=board.md -->',
      '合计 199/199',
      '<!-- verifact: end -->',
      '当前实现 keygen = 103µs'
    ].join('\n')
  });
  const report = await engine.run(dispConfig(root), {});
  const w = report.counts.dispositionWarnings;
  assert.ok(w, '应输出 dispositionWarnings');
  const files = w.fullyDispositionedFiles.map((f) => f.file);
  assert.strictEqual(files.length, 1, '只有 all-narrative.md 应被列出，实际=' + JSON.stringify(files));
  assert.ok(/all-narrative\.md$/.test(files[0]), '列出的应是 all-narrative.md，实际=' + files[0]);
  assert.strictEqual(w.fullyDispositionedFiles[0].claims >= 1, true, '应带出条数');
  fs.rmSync(root, { recursive: true, force: true });
});

test('disposition: 写错声明让整次运行失败（不允许静默丢文档）', async () => {
  const root = tmpProject({
    'doc.md': '# 状态\n| 合计 | 199/199 | <!-- verifact: disposition=progress -->\n'
  });
  let threw = null;
  try { await engine.run(dispConfig(root), {}); } catch (e) { threw = e; }
  assert.ok(threw, '应当让整次运行失败，但没有');
  assert.ok(/处置声明解析失败/.test(threw.message), '错误信息应指明处置声明解析失败，实际=' + threw.message);
  fs.rmSync(root, { recursive: true, force: true });
});

// ---------- 标准编号不是比值（#101） ----------

test('claims: FIPS 203/205 被认成标准编号，不是命中率', () => {
  const text = '# 合规\n- 密码实现遵循 NIST FIPS 203/205 标准\n';
  const claims = extractClaims(text, 'docs/a.md', { modules: MODULES });
  const r = claims.find((c) => c.kind === 'ratio');
  assert.ok(r, '应抽到一条 ratio 形状的声明，实际=' + JSON.stringify(claims.map((c) => [c.kind, c.value && c.value.raw])));
  assert.strictEqual(r.notMeasurement, 'standard-prefix', '原因应为 standard-prefix，实际=' + r.notMeasurement);
});

test('claims: GB/T、ISO/IEC 与 ePrint 编号同样不当比值', () => {
  const text = [
    '- 遵循 GB/T 32918/32905 规范',
    '- 对齐 ISO/IEC 18033/18032 系列',
    '- 参考文献 ePrint 2025/1986'
  ].join('\n');
  const claims = extractClaims(text, 'docs/a.md', { modules: MODULES });
  const ratios = claims.filter((c) => c.kind === 'ratio');
  assert.ok(ratios.length >= 1, '应抽到比值形状，实际=' + JSON.stringify(claims.map((c) => c.value && c.value.raw)));
  assert.ok(ratios.every((c) => c.notMeasurement),
    '这些必须全部被认成标准编号，实际=' + JSON.stringify(ratios.map((c) => [c.value.raw, c.notMeasurement])));
  const ep = ratios.find((c) => c.value.raw === '2025/1986');
  assert.strictEqual(ep.notMeasurement, 'standard-prefix', 'ePrint 编号应由前缀识别，实际=' + ep.notMeasurement);
});

test('claims: 年份区间 2021/2022 不当比值', () => {
  const claims = extractClaims('# 时间线\n2021/2022 两年间的迁移记录\n', 'docs/a.md', { modules: MODULES });
  const r = claims.filter((c) => c.kind === 'ratio');
  assert.ok(r.length >= 1, '应抽到比值形状');
  assert.strictEqual(r[0].notMeasurement, 'year-pair', '实际=' + r[0].notMeasurement);
});

test('claims: 真正的通过率紧跟着 NIST 字样也不能被误杀（防假阴性）', () => {
  const claims = extractClaims('# 结果\nNIST 测试集通过 10/10\n', 'docs/a.md', { modules: MODULES });
  const r = claims.find((c) => c.kind === 'ratio');
  assert.ok(r, '应抽到 10/10');
  assert.strictEqual(r.notMeasurement, undefined,
    'NIST … 10/10 是真声明，不得被标准名误杀（窗口必须贴着数字）');
});

// ---------- stableKey（内容寻址身份，#96） ----------

const { assignStableKeys, normalizeContext } = require('../src/core/stable-key');

function keysOf(doc, file) {
  const claims = extractClaims(doc, file || 'docs/a.md', { modules: MODULES });
  assignStableKeys(claims);
  return claims;
}

function byKey(claims, key) {
  return claims.filter((c) => c.key === key);
}

test('stableKey: 在声明上方插入一行，身份不变（而 id 会变）', () => {
  const before = ['# 状态', '', '| KAT | 10,000/10,000 |'].join('\n');
  const after = ['# 状态', '', '<!-- 新增的一行说明 -->', '', '| KAT | 10,000/10,000 |'].join('\n');
  const a = byKey(keysOf(before), 'kat')[0];
  const b = byKey(keysOf(after), 'kat')[0];
  assert.ok(a && b, '两次都应抽到 KAT 声明');
  assert.notStrictEqual(a.id, b.id, 'id 含行号，插行后必然改变（这是要修的问题本身）');
  assert.strictEqual(a.stableKey, b.stableKey, 'stableKey 必须不变，实际 ' + a.stableKey + ' vs ' + b.stableKey);
});

test('stableKey: CRLF 与 LF 得到同一个键（Windows 本地与 Actions Linux 必须一致）', () => {
  const lf = ['# 状态', '', '| KAT | 10,000/10,000 |', '| p95 | 78.5ms |'].join('\n');
  const crlf = lf.replace(/\n/g, '\r\n');
  const a = keysOf(lf).map((c) => c.stableKey).sort();
  const b = keysOf(crlf).map((c) => c.stableKey).sort();
  assert.deepStrictEqual(b, a, 'CRLF 与 LF 的身份必须一致');
});

test('stableKey: 行首缩进变化不改变身份', () => {
  const a = byKey(keysOf('| KAT | 10,000/10,000 |'), 'kat')[0];
  const b = byKey(keysOf('    | KAT | 10,000/10,000 |'), 'kat')[0];
  assert.strictEqual(a.stableKey, b.stableKey, '缩进属于排版，不该改身份');
});

test('stableKey: 行尾追加 disposition 注释不改变身份（否则标注动作本身制造假迁移）', () => {
  const plain = '| KAT | 10,000/10,000 |';
  const annotated = '| KAT | 10,000/10,000 | <!-- verifact: disposition=progress owner=board.md -->';
  const a = byKey(keysOf(plain), 'kat')[0];
  const b = byKey(keysOf(annotated), 'kat')[0];
  assert.strictEqual(b.disposition, 'progress', '注释应被处置层识别');
  assert.strictEqual(a.stableKey, b.stableKey, 'stableKey 不该把注释算进上下文');
  assert.strictEqual(normalizeContext(annotated), '| KAT | 10,000/10,000 |', '注释必须被剥掉');
});

test('stableKey: 改数字本身必须换身份（不能拿旧历史冒充同一条）', () => {
  const a = byKey(keysOf('| KAT | 10,000/10,000 |'), 'kat')[0];
  const b = byKey(keysOf('| KAT | 9,999/10,000 |'), 'kat')[0];
  assert.notStrictEqual(a.stableKey, b.stableKey, '值变了就不该复用同一个身份');
});

test('stableKey: 同一文件两条完全相同的声明给两个身份，并有 #2 后缀', () => {
  const doc = ['| KAT | 10,000/10,000 |', '| KAT | 10,000/10,000 |'].join('\n');
  const claims = keysOf(doc);
  assert.strictEqual(claims.length, 2, '应抽到两条，实际 ' + claims.length);
  assert.notStrictEqual(claims[0].stableKey, claims[1].stableKey, '完全相同的两行也必须是两个身份');
  assert.ok(!/#/.test(claims[0].stableKey), '第一条不带后缀，实际 ' + claims[0].stableKey);
  assert.ok(/#2$/.test(claims[1].stableKey), '第二条应带 #2，实际 ' + claims[1].stableKey);
  assert.strictEqual(claims[0].stableKeyGroupSize, 2, '两条都应标记组大小，供报告告警');
  assert.strictEqual(claims[1].stableKeyIndex, 2);
});

test('stableKey: 重复声明的后缀在无关行插入后保持稳定', () => {
  const base = ['| KAT | 10,000/10,000 |', '| KAT | 10,000/10,000 |'];
  const shifted = ['# 标题', ''].concat(base);
  const a = keysOf(base.join('\n')).map((c) => c.stableKey);
  const b = keysOf(shifted.join('\n')).map((c) => c.stableKey);
  assert.deepStrictEqual(b, a, '插入无关行不应让 #2 变成 #1');
});

test('stableKey: normalizeContext 剥注释、压空白、统一换行', () => {
  assert.strictEqual(normalizeContext('  a\tb  \r\nc  '), 'a b c');
  assert.strictEqual(normalizeContext('| K | 1 | <!-- verifact: disposition=narrative why="x" -->'), '| K | 1 |');
  assert.strictEqual(normalizeContext('x\r\ny'), normalizeContext('x\ny'), 'CRLF 与 LF 必须等价');
  assert.strictEqual(normalizeContext('    | K | 1 |'), normalizeContext('| K | 1 |'), '缩进必须被吃掉');
});

test('stableKey: 形状为 file:kind:key:12位十六进制', () => {
  const c = byKey(keysOf('| KAT | 10,000/10,000 |', 'docs/sub/a.md'), 'kat')[0];
  assert.ok(/^docs\/sub\/a\.md:ratio:kat:[0-9a-f]{12}$/.test(c.stableKey), '实际 ' + c.stableKey);
});

// ---------- history schema 2：稳定键与迁移（#96） ----------

const os2 = require('os');
const { readRuns, appendRun, HISTORY_SCHEMA } = require('../src/history');

function projectForHistory(files, extra) {
  const root = tmpProject(files);
  const cfg = loadConfig({
    cwd: root,
    overrides: Object.assign({
      docs: { roots: ['.'], exclude: ['**/node_modules/**'], maxFiles: 20, maxFileBytes: 1048576 },
      artifacts: { roots: ['.'], exclude: ['**/node_modules/**'], maxFiles: 20, maxFileBytes: 1048576 },
      modules: ['ML-KEM-768', 'SM2'],
      cache: { enabled: true, dir: '.verifact', maxHistory: 20 },
      gate: { failOn: 'none' },
      ignore: [],
      deny: [],
      // 用错值做人工绑定：状态恒为 drift —— 既非 unbound，也不依赖产出物
      bindings: [{ kind: 'ratio', expect: '10000/10000' }]
    }, extra || {})
  });
  return { root, cfg };
}

test('history: schema 1 记录被丢弃并计数，不做启发式映射', () => {
  const { root, cfg } = projectForHistory({ 'doc.md': '| KAT | 9,999/10,000 |\n' });
  const dir = path.join(root, '.verifact');
  fs.mkdirSync(dir, { recursive: true });
  const legacy = { generatedAt: '2026-10-01T00:00:00.000Z', counts: {}, states: { 'doc.md:L1:ratio:kat': 'drift' } };
  fs.writeFileSync(path.join(dir, 'history.jsonl'), JSON.stringify(legacy) + '\n', 'utf8');
  const runs = readRuns(cfg, root, 10);
  assert.strictEqual(runs.length, 0, 'schema 1 记录不应被当作可比基准，实际=' + runs.length);
  assert.strictEqual(runs.legacyDropped, 1, '应报告被丢弃的旧记录条数，实际=' + runs.legacyDropped);
  fs.rmSync(root, { recursive: true, force: true });
});

test('history: 在声明上方插入 N 行，diffRuns 产生零迁移（#96 的 DoD）', async () => {
  const base = [
    '| KAT | 9,999/10,000 |',
    '| TVLA | 9,999/10,000 |'
  ].join('\n');
  const shifted = ['# 标题', '', '<!-- 三行新注释之一 -->', '', '<!-- 又一行 -->', '', base].join('\n');
  const { root, cfg } = projectForHistory({ 'doc.md': base });

  const first = await engine.run(cfg, {});
  assert.ok(first.claims.length >= 2, '第一次运行应抽到声明，实际=' + first.claims.length);
  assert.strictEqual(first.claims.every((c) => c.status !== 'unbound'), true, '测试前提：声明必须非 unbound');

  // 在原文件上方插入 6 行（含标题、空行、注释），行号整体位移
  fs.writeFileSync(path.join(root, 'doc.md'), shifted, 'utf8');
  const second = await engine.run(cfg, {});

  const runs = readRuns(cfg, root, 10);
  assert.strictEqual(runs.length, 2, '两次运行都应进历史，实际=' + runs.length);
  assert.strictEqual(runs[0].schema, HISTORY_SCHEMA, '历史记录应标记 schema 2');
  const d = diffRuns(runs[0], runs[1]);
  assert.strictEqual(d.all.length, 0, '插入无关行不应产生任何迁移，实际=' + JSON.stringify(d.all.map((c) => c.key + ' ' + c.from + '->' + c.to)));

  // 对照：如果用行号 id 当键，同一份改动会显示成迁移 —— 证明这条测试有辨别力
  const asIdStates = (r) => { const m = {}; for (const c of r.claims) if (c.status !== 'unbound') m[c.id] = c.status; return m; };
  const byId = diffRuns({ states: asIdStates(first) }, { states: asIdStates(second) });
  assert.ok(byId.all.length > 0, '按行号 id 比对应当出现迁移（否则测试无辨别力）');

  fs.rmSync(root, { recursive: true, force: true });
});

test('stableKey: 同一行写了两次同一个数时，报告列出重复声明', async () => {
  const { root, cfg } = projectForHistory({
    'doc.md': '| KeyGen | 1.58 ms | **2.04 ms** | 1.71 ms | 2.77 ms | 11.77 ms | 11.77 ms | **489/s** |\n'
  });
  const report = await engine.run(cfg, {});
  const dups = report.duplicateClaims || [];
  assert.strictEqual(dups.length, 1, '应报告 1 组重复声明，实际=' + JSON.stringify(dups.map((d) => d.key)));
  assert.strictEqual(dups[0].lines.length, 2, '该组应含两处，实际=' + JSON.stringify(dups[0].lines));
  assert.strictEqual(report.counts.duplicateClaimGroups, 1, '计数应与列表一致');
  fs.rmSync(root, { recursive: true, force: true });
});

// ---------- 扫描崩溃必须变红（#95） ----------

const { scanFiles } = require('../src/pooled-scan');
const { spawnSync } = require('child_process');

test('scan: 真实读取失败被标成 fatal（too_large 不是同类）', async () => {
  const res = await scanFiles([
    { rel: 'docs/missing.md', full: path.join(FIX, 'docs', '__does_not_exist__.md') }
  ], { modules: MODULES });
  assert.strictEqual(res.errors.length, 1, '应记录 1 条错误，实际=' + JSON.stringify(res.errors));
  assert.strictEqual(res.errors[0].fatal, true, '读取崩溃必须标记 fatal');
  assert.strictEqual(res.errors[0].rel, 'docs/missing.md');
});

test('scan: 超过 maxFileBytes 只算跳过，不算 fatal', async () => {
  const root = tmpProject({ 'big.md': '| KAT | 1/2 |\n' + 'x'.repeat(4000) });
  const res = await scanFiles([{ rel: 'big.md', full: path.join(root, 'big.md') }], { modules: MODULES, maxBytes: 100 });
  assert.strictEqual(res.errors.length, 1);
  assert.strictEqual(res.errors[0].reason, 'too_large');
  assert.ok(!res.errors[0].fatal, 'too_large 不应是 fatal');
  assert.ok(res.errors[0].bytes > 100, '应记录实际字节数，实际=' + res.errors[0].bytes);
  fs.rmSync(root, { recursive: true, force: true });
});

function crashScanner(rel) {
  return async () => ({
    results: [],
    errors: [{ rel, reason: 'EIO: simulated read failure', fatal: true }],
    workers: 0
  });
}

test('engine: 扫描崩溃默认中止，报出文件名与逃生阀', async () => {
  const root = tmpProject({ 'a.md': '| KAT | 10,000/10,000 |\n' });
  const cfg = dispConfig(root);
  await assert.rejects(
    () => engine.run(cfg, { scanFiles: crashScanner('docs/crash.md') }),
    (e) => {
      assert.strictEqual(e.name, 'ScanError', '错误类型应是 ScanError，实际=' + e.name);
      assert.ok(e.message.includes('docs/crash.md'), '错误必须点名文件，实际=' + e.message);
      assert.ok(e.message.includes('--allow-scan-errors'), '错误必须给出逃生阀，实际=' + e.message);
      return true;
    }
  );
  fs.rmSync(root, { recursive: true, force: true });
});

test('engine: --allow-scan-errors 时继续，但把被跳过的文件逐条列出', async () => {
  const root = tmpProject({ 'a.md': '| KAT | 10,000/10,000 |\n' });
  const cfg = dispConfig(root);
  const report = await engine.run(cfg, { scanFiles: crashScanner('docs/crash.md'), allowScanErrors: true });
  assert.strictEqual(report.meta.toleratedScanErrors, 1, '应记录 1 条被容忍的错误');
  assert.strictEqual(report.meta.skippedFiles.length, 1, 'skippedFiles 必须逐条列出');
  assert.strictEqual(report.meta.skippedFiles[0].file, 'docs/crash.md');
  assert.strictEqual(report.meta.skippedFiles[0].tolerated, true);
  assert.strictEqual(report.counts.claims, 0, '被跳过的文件不能凭空贡献声明');
  fs.rmSync(root, { recursive: true, force: true });
});

test('engine: 处置声明错误即使开了 --allow-scan-errors 也必须中止', async () => {
  const root = tmpProject({ 'a.md': '| KAT | 10,000/10,000 |\n' });
  const cfg = dispConfig(root);
  const scanner = async () => ({
    results: [],
    errors: [{ rel: 'docs/bad.md', reason: 'disposition_error', detail: '未知 disposition', fatal: true }],
    workers: 0
  });
  await assert.rejects(
    () => engine.run(cfg, { scanFiles: scanner, allowScanErrors: true }),
    (e) => e.name === 'DispositionError'
  );
  fs.rmSync(root, { recursive: true, force: true });
});

test('CLI: 崩溃文件默认 exit 1；--allow-scan-errors 时 exit 0 且报告点名', () => {
  const root = tmpProject({
    'verifact.json': JSON.stringify({
      docs: { roots: ['docs'] },
      artifacts: { roots: ['.'] },
      cache: { enabled: false },
      gate: { failOn: 'none' }
    }, null, 2),
    'docs/a.md': '# 状态\n\n| KAT | 10,000/10,000 |\n',
    'docs/crash.md': '# 崩溃\n\n| TVLA | 10,000/10,000 |\n',
    // NODE_OPTIONS 预加载：让读取 crash.md 时抛 EIO。这是唯一能在子进程里
    // 稳定复现"读失败"而不依赖操作系统权限的办法。
    'crash-hook.cjs': [
      "'use strict';",
      "const fs = require('fs');",
      'const orig = fs.readFileSync;',
      'fs.readFileSync = function (file, ...rest) {',
      "  if (typeof file === 'string' && file.endsWith('crash.md')) {",
      "    const e = new Error('EIO: simulated read failure');",
      "    e.code = 'EIO';",
      '    throw e;',
      '  }',
      '  return orig.call(fs, file, ...rest);',
      '};',
      ''
    ].join('\n')
  });
  const cli = path.join(__dirname, '..', 'bin', 'verifact.js');
  const env = Object.assign({}, process.env, { NODE_OPTIONS: '--require ' + path.join(root, 'crash-hook.cjs') });

  const red = spawnSync(process.execPath, [cli, 'verify', '--format', 'json'], { cwd: root, env, encoding: 'utf8' });
  assert.strictEqual(red.status, 1, '崩溃必须 exit 1，实际=' + red.status + ' stderr=' + red.stderr);
  assert.ok((red.stderr || '').includes('crash.md'), 'stderr 必须点名崩溃文件，实际=' + red.stderr);

  const green = spawnSync(process.execPath, [cli, 'verify', '--allow-scan-errors'], { cwd: root, env, encoding: 'utf8' });
  assert.strictEqual(green.status, 0, '逃生阀下应 exit 0，实际=' + green.status + ' stderr=' + green.stderr);
  assert.ok(green.stdout.includes('1 个文件扫描失败'), '报告必须承认有文件没进统计');
  assert.ok(green.stdout.includes('docs/crash.md'), '报告必须点名被跳过的文件');
  fs.rmSync(root, { recursive: true, force: true });
});

// ---------- CLI: --version / -v ----------

test('cli: --version 与 -v 输出版本号并以 0 退出', () => {
  const cli = path.join(__dirname, '..', 'bin', 'verifact.js');
  const expected = require('../package.json').version;
  for (const flag of ['--version', '-v']) {
    const r = spawnSync(process.execPath, [cli, flag], { encoding: 'utf8' });
    assert.strictEqual(r.status, 0, flag + ' 应 exit 0，实际=' + r.status + ' stderr=' + (r.stderr || '').slice(0, 120));
    assert.strictEqual(r.stdout.trim(), expected, flag + ' 应输出 ' + expected + '，实际=' + JSON.stringify(r.stdout));
    assert.ok(!/Usage|用法/.test(r.stdout), flag + ' 不应打印帮助，实际输出前 80 字符=' + r.stdout.slice(0, 80));
  }
});

test('sealed: shipped verifact.json patterns must match the real claim.file labels', () => {
  const shipped = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'verifact.json'), 'utf8'));
  assert.ok(Array.isArray(shipped.sealed) && shipped.sealed.length > 0, 'shipped config must declare at least one sealed pattern');
  // claim.file is "<root label>/<relative path>", e.g. fibemate/docs/tsa/... or
  // fibemate/www/docs/tsa/... . A pattern like "docs/tsa/**" therefore matches
  // nothing in a real scan, which silently turns the rule into a no-op.
  const realLabels = [
    'fibemate/docs/tsa/2026-06-25/hardware/ntt-pipeline-v1.3-report.md',
    'fibemate/www/docs/tsa/2026-07-17-lg-gen/lg-075-README.md'
  ];
  for (const p of shipped.sealed) {
    const hit = realLabels.some((f) => engine.sealedPattern({ file: f }, { sealed: [p] }) === p);
    assert.ok(hit, 'sealed pattern ' + JSON.stringify(p) + ' matches no real file label (labels look like ' + realLabels[0] + ')');
  }
});

test('cli: version 子命令与 --version 一致（防两条路径漂移）', () => {
  const cli = path.join(__dirname, '..', 'bin', 'verifact.js');
  const sub = spawnSync(process.execPath, [cli, 'version'], { encoding: 'utf8' });
  const flag = spawnSync(process.execPath, [cli, '--version'], { encoding: 'utf8' });
  assert.strictEqual(sub.status, 0);
  assert.strictEqual(flag.status, 0);
  assert.strictEqual(sub.stdout.trim(), flag.stdout.trim(), '两条路径必须输出同一个版本号');
});

// ---------- CLI exit codes: the gate must be able to say no ----------

// These assertions exist because every other drift test stops at report.gate.failed.
// A report flag is not a gate. The gate is `process.exit(1)`, and until it is
// observed from outside the process, "verifact blocks drift" is an assumption.

const http = require('http');

const CLI = path.join(__dirname, '..', 'bin', 'verifact.js');

function runCli(args, cwd) {
  return spawnSync(process.execPath, [CLI].concat(args), {
    cwd: cwd || FIX,
    encoding: 'utf8',
    env: Object.assign({}, process.env, { NO_COLOR: '1' })
  });
}

function copyFixtures(dirs) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'verifact-cli-'));
  for (const d of dirs) fs.cpSync(path.join(FIX, d), path.join(root, d), { recursive: true });
  return root;
}

test('cli gate: a real drift exits 1, and the same scan with --fail-on none exits 0', () => {
  const root = copyFixtures(['docs', 'artifacts']);
  const base = ['verify', '--docs', 'docs', '--artifacts', 'artifacts', '--no-cache'];

  const red = runCli(base, root);
  assert.strictEqual(red.status, 1, 'drift must exit 1, got ' + red.status + ' stderr=' + (red.stderr || '').slice(0, 300));
  assert.ok(/drift/i.test(red.stdout), 'the report must say drift, got ' + red.stdout.slice(0, 200));
  assert.ok(!/internal_error|TypeError|ReferenceError/.test(red.stderr || ''), 'exit 1 must come from the gate, not a crash: ' + red.stderr.slice(0, 300));

  // Mutation control. Same files, same scan, only the policy differs. If this run
  // is also 1, then the assertion above proves nothing about the gate.
  const green = runCli(base.concat(['--fail-on', 'none']), root);
  assert.strictEqual(green.status, 0, 'with --fail-on none the same project must exit 0, got ' + green.status + ' stderr=' + (green.stderr || '').slice(0, 300));

  fs.rmSync(root, { recursive: true, force: true });
});

test('cli gate: unbound claims are reported, exit 0 by default, exit 1 under --fail-on review', () => {
  // Docs with claims but no artifacts at all: nothing can bind.
  const root = copyFixtures(['docs']);
  fs.mkdirSync(path.join(root, 'artifacts'), { recursive: true });
  const base = ['verify', '--docs', 'docs', '--artifacts', 'artifacts', '--no-cache', '--format', 'json'];

  const soft = runCli(base, root);
  assert.strictEqual(soft.status, 0, 'unbound alone must not fail the default gate, got ' + soft.status + ' stderr=' + (soft.stderr || '').slice(0, 300));
  const report = JSON.parse(soft.stdout);
  const loose = report.counts.unbound + report.counts.ambiguous;
  assert.ok(loose >= 1, 'expected unbound or ambiguous claims, got ' + JSON.stringify(report.counts));

  const strict = runCli(base.concat(['--fail-on', 'review']), root);
  assert.strictEqual(strict.status, 1, 'review policy must exit 1 when claims are unbound, got ' + strict.status);
  const strictReport = JSON.parse(strict.stdout);
  assert.strictEqual(strictReport.gate.failed, true, 'gate.failed must agree with the exit code');

  fs.rmSync(root, { recursive: true, force: true });
});

test('cli config: a missing config file exits 2 with config_error', () => {
  const root = tmpProject({ 'docs/a.md': 'x\n' });
  const r = runCli(['verify', '--config', 'nope.json'], root);
  assert.strictEqual(r.status, 2, 'usage/config errors exit 2, got ' + r.status + ' stderr=' + (r.stderr || '').slice(0, 200));
  const err = JSON.parse(r.stderr.trim());
  assert.strictEqual(err.error, 'config_error', 'stderr must name the error class, got ' + r.stderr.slice(0, 200));
  assert.ok(/nope\.json/.test(JSON.stringify(err)), 'the error must name the path: ' + r.stderr.slice(0, 300));
  fs.rmSync(root, { recursive: true, force: true });
});

test('cli config: invalid JSON exits 2 and does not pretend to have scanned', () => {
  const root = tmpProject({ 'verifact.json': '{ this is not json', 'docs/a.md': 'x\n' });
  const r = runCli(['verify'], root);
  assert.strictEqual(r.status, 2, 'invalid config exits 2, got ' + r.status + ' stdout=' + (r.stdout || '').slice(0, 200));
  const err = JSON.parse(r.stderr.trim());
  assert.strictEqual(err.error, 'config_error');
  assert.ok(/not valid JSON/i.test(err.message), 'the message must say what is wrong: ' + JSON.stringify(err));
  assert.ok(!/PASS|verified/i.test(r.stdout || ''), 'a broken config must not produce a report');
  fs.rmSync(root, { recursive: true, force: true });
});

test('cli usage: unknown subcommand and empty argv exit 2 instead of 0', () => {
  const unknown = runCli(['frobnicate'], FIX);
  assert.strictEqual(unknown.status, 2, 'unknown subcommand must exit 2, got ' + unknown.status);
  const err = JSON.parse(unknown.stderr.trim());
  assert.strictEqual(err.error, 'usage_error', 'stderr must name usage_error, got ' + unknown.stderr.slice(0, 200));

  const empty = runCli([], FIX);
  assert.strictEqual(empty.status, 2, 'no arguments must exit 2 (help is not success), got ' + empty.status);
  assert.ok(/verifact/i.test(empty.stdout), 'no arguments must print the help text');
});

test('scan pool: ten files actually go through workers and agree with the inline extractor', async () => {
  // worker.js duplicates the scan loop that pooled-scan.js runs inline. Nothing
  // compared the two, so a fix applied to one side could silently miss the other.
  // Below 8 files scanFiles falls back to inline, which is why this uses ten:
  // the assertion on res.workers is what proves the pool really ran.
  const files = [];
  for (let i = 0; i < 10; i++) files.push({ rel: 'docs/d' + i + '.md', text: '| KAT | 10,000/10,000 |\n' });
  const root = tmpProject(Object.fromEntries(files.map((f) => [f.rel, f.text])));
  const input = files.map((f) => ({ rel: f.rel, full: path.join(root, f.rel) }));

  const res = await scanFiles(input, { modules: MODULES });
  assert.ok(res.workers >= 1, 'the pool must actually run, workers=' + res.workers);
  assert.strictEqual(res.errors.length, 0, 'no scan errors expected, got ' + JSON.stringify(res.errors));
  assert.strictEqual(res.results.length, files.length, 'every file must come back, got ' + res.results.length);

  const seen = new Map(res.results.map((r) => [r.rel, r.claims]));
  for (const f of files) {
    const mine = seen.get(f.rel);
    assert.ok(mine, 'missing result for ' + f.rel);
    const expected = extractClaims(f.text, f.rel, { modules: MODULES });
    assert.strictEqual(mine.length, expected.length, 'claim count differs for ' + f.rel + ': pool=' + mine.length + ' inline=' + expected.length);
    assert.deepStrictEqual(mine.map((c) => c.key), expected.map((c) => c.key), 'claim keys differ for ' + f.rel);
  }
  fs.rmSync(root, { recursive: true, force: true });
});

test('serve: the dashboard answers health and config without scanning anything', async () => {
  const root = tmpProject({ 'docs/a.md': '| k | 1 ms |\n' });
  const cfg = dispConfig(root);
  const api = require('../src/server/api');
  const logger = require('../src/logger').create({ quiet: true });
  const server = api.createServer(cfg, logger);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  const get = (p) => new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: p, agent: false }, (res) => {
      let b = '';
      res.on('data', (d) => { b += d; });
      res.on('end', () => resolve({ code: res.statusCode, body: b }));
    }).on('error', reject);
  });

  const health = await get('/api/health');
  assert.strictEqual(health.code, 200, '/api/health must be 200, got ' + health.code);
  assert.strictEqual(JSON.parse(health.body).status, 'ok');

  const conf = await get('/api/config');
  assert.strictEqual(conf.code, 200, '/api/config must be 200, got ' + conf.code);
  assert.strictEqual(JSON.parse(conf.body).failOn, 'drift', 'the dashboard must report the real gate policy');

  const missing = await get('/definitely-not-a-route');
  assert.strictEqual(missing.code, 404, 'unknown routes must 404, got ' + missing.code);

  if (server.closeAllConnections) server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  fs.rmSync(root, { recursive: true, force: true });
});

// ---------- pendingArtifact (explicit "no artefact yet" label) ----------

function pendingFixture() {
  const os = require('os');
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'verifact-pending-'));
  fs.mkdirSync(path.join(base, 'docs'), { recursive: true });
  fs.mkdirSync(path.join(base, 'artifacts'), { recursive: true });
  fs.writeFileSync(path.join(base, 'docs', 'bench.md'), '# bench\n\nHandshake p95=78.5ms.\n', 'utf8');
  fs.writeFileSync(path.join(base, 'artifacts', 'stuff.json'), JSON.stringify({ note: 'nothing comparable' }), 'utf8');
  return base;
}

test('pendingArtifact: relabels an unbound claim, and changes nothing else', async () => {
  const base = pendingFixture();
  const overrides = {
    docs: { roots: ['docs'], exclude: ['**/node_modules/**'], maxFiles: 20 },
    artifacts: { roots: ['artifacts'], exclude: ['**/node_modules/**'], maxFiles: 20 },
    cache: { enabled: false },
    gate: { failOn: 'drift' }
  };

  const control = await engine.run(loadConfig({ cwd: base, overrides }), {});
  const claim = control.claims.find((c) => c.kind === 'kv' && c.key === 'p95');
  assert.ok(claim, 'fixture must produce a p95 claim');
  assert.strictEqual(claim.status, 'unbound', 'control: no artefact entry, so unbound, got ' + claim.status);
  assert.strictEqual(claim.reason, 'no_artifact_entry', 'control keeps the plain reason, got ' + claim.reason);
  assert.strictEqual(control.counts.pendingArtifact, 0, 'control must not invent a pending count');

  const labelled = await engine.run(loadConfig({
    cwd: base,
    overrides: Object.assign({}, overrides, {
      pendingArtifact: [{ file: '**/bench.md', kind: 'kv', key: 'p95', why: 'no stored output yet' }]
    })
  }), {});
  const marked = labelled.claims.find((c) => c.kind === 'kv' && c.key === 'p95');
  assert.strictEqual(marked.status, 'unbound', 'the verdict must stay unbound, got ' + marked.status);
  assert.strictEqual(marked.reason, 'pending_artifact', 'the reason must name the pending artefact, got ' + marked.reason);
  assert.strictEqual(marked.score, claim.score, 'the score must not change');
  assert.strictEqual(labelled.counts.unbound, control.counts.unbound, 'the unbound denominator must not shrink');
  assert.strictEqual(labelled.counts.verified, control.counts.verified, 'nothing may become verified');
  assert.strictEqual(labelled.counts.pendingArtifact, 1, 'one labelled claim expected, got ' + labelled.counts.pendingArtifact);
  assert.strictEqual(labelled.gate.failed, false, 'labelling must not turn the gate red');

  fs.rmSync(base, { recursive: true, force: true });
});

test('pendingArtifact: a drift is never relabelled as pending', async () => {
  const cfg = loadConfig({
    cwd: FIX,
    overrides: {
      docs: { roots: ['docs'], exclude: ['**/node_modules/**'], maxFiles: 200 },
      artifacts: { roots: ['artifacts'], exclude: ['**/node_modules/**'], maxFiles: 500 },
      modules: ['ML-KEM-768', 'SM2'],
      cache: { enabled: false },
      gate: { failOn: 'drift' },
      pendingArtifact: [{ file: '**/report.md', kind: 'kv', key: 'p95', why: 'trying to hide a drift' }]
    }
  });
  const report = await engine.run(cfg, {});
  const pending = report.claims.filter((c) => c.reason === 'pending_artifact');
  assert.strictEqual(pending.length, 0, 'a claim with a comparable mismatch must stay a drift, got ' + pending.length + ' pending');
  assert.ok(report.counts.drift >= 1, 'the p95 mismatch must still be reported as drift');
  assert.strictEqual(report.counts.pendingArtifact, 0, 'pending count must stay zero here');
  assert.strictEqual(report.gate.failed, true, 'the gate must stay red');
});

// ---------- 跨版本 ctx 长度差分（社区实验，声明绑产物） ----------

// 来源：openwitness.net/p/15250 的社区实验（经 eprint-2026-12-12.md 转述）：
// liboqs 0.14/0.15 的 pq-crystals 接口与 0.16/0.17 的 mldsa-native 接口，
// 在 ctx 长度 0/1/253/254/255 与 ML-DSA 44/65/87 上与 OpenSSL 3.5.9 字节一致。
// 本用例只验证「15/15 这个声明能绑定到产物、改一个数必红」，不执行密码学代码。
test('ctx 差分: 15/15 绑定产物，14/15 必判漂移（负控）', () => {
  const os = require('os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verifact-ctx-'));
  const artPath = path.join(dir, 'ctx_matrix.json');
  const writeArt = (ratio) => fs.writeFileSync(artPath, JSON.stringify({
    ctx_differential: `byte-identical ${ratio} (ctx 0, 1, 253, 254, 255; ML-DSA 44, 65, 87; OpenSSL 3.5.9)`
  }), 'utf8');
  const cfg = { __cwd: dir, artifacts: { roots: ['.'], exclude: [], maxDepth: 2, maxFileBytes: 1e6, maxFiles: 10 } };
  const text = 'ctx_differential 15/15 cases byte-identical（ctx 0, 1, 253, 254, 255；ML-DSA 44, 65, 87）。';
  const claims = extractClaims(text, 'inline.md', { modules: MODULES });
  const ratios = claims.filter((c) => c.kind === 'ratio');
  assert.strictEqual(ratios.length, 1, '本行只应抽出一个比率声明；实际=' + ratios.map((c) => c.raw).join(','));

  writeArt('15/15');
  let index = buildIndex(collectArtifacts(cfg, MODULES));
  assert.strictEqual(resolveClaim(ratios[0], index, { minScore: 0.45 }).status, 'verified', '15/15 应绑定到产物');

  writeArt('14/15');
  index = buildIndex(collectArtifacts(cfg, MODULES));
  assert.strictEqual(resolveClaim(ratios[0], index, { minScore: 0.45 }).status, 'drift', '14/15 必须判漂移（负控）');
});

// ---------- 单位不是键：同单位 ≠ 同量（2026-12-17 A1） ----------
// 现场：docs/research/tvla-effect-floor.md:323 的 `+13.4 ns`（A20−B20 均值差）
// 被键 `t-ns`、单位 token `ns` 绑到 pqc-hw-bench/hardware/README.md:47 的 WNS 9.752 ns
// （建立时间余量），判 drift。两个数都没写错，错的是「只共享单位就当同名」。

const WNS_ENTRY = {
  source: 'pqc-hw-bench/hardware/README.md',
  path: 'pqc-hw-bench/hardware/README.md#L47#wns-ns',
  keyTokens: ['wns', 'ns', 'setup', 'failing'],
  primaryToken: 'ns',
  module: null,
  value: mkValue('9.752', 'ns'),
  raw: '| WNS | **+9.733 ns** | +9.752 ns | Setup 0 failing |'
};

function oneEntryIndex(entry) {
  const byToken = new Map();
  for (const t of entry.keyTokens) byToken.set(t, [entry]);
  return { byToken, presence: [], entries: [entry], fileLines: new Map() };
}

test('单位不是键: 13.4 ns 不得绑到 WNS 9.752 ns（负控，必须报歧义）', () => {
  const claim = {
    kind: 'measure', key: 't-ns', keyTokens: ['t', 'ns'], primaryToken: 'ns',
    module: null, value: mkValue('13.4', 'ns')
  };
  const res = resolveClaim(claim, oneEntryIndex(WNS_ENTRY), {});
  assert.strictEqual(res.status, 'ambiguous', '同单位不同量必须报 ambiguous，不得 verified/drift');
  assert.strictEqual(res.reason, 'unit_only_overlap');
  assert.strictEqual(res.candidates, 1);
  assert.strictEqual(res.alternatives[0].path, WNS_ENTRY.path);
});

test('单位不是键: WNS 自己的声明仍然绑得上（正控，不能被顺手关掉）', () => {
  const claim = {
    kind: 'measure', key: 'wns-ns', keyTokens: ['wns', 'ns'], primaryToken: 'ns',
    module: null, value: mkValue('9.755', 'ns')
  };
  const res = resolveClaim(claim, oneEntryIndex(WNS_ENTRY), {});
  assert.strictEqual(res.status, 'verified', '带语义 token wns 的声明必须照旧绑定');
});

test('单位不是键: 纯单位声明（无语义 token）行为不变', () => {
  const claim = {
    kind: 'measure', key: 'ns', keyTokens: ['ns'], primaryToken: 'ns',
    module: null, value: mkValue('9.752', 'ns')
  };
  const res = resolveClaim(claim, oneEntryIndex(WNS_ENTRY), {});
  assert.strictEqual(res.status, 'verified', '只有单位可依时不能一并禁掉，否则是另一种假红');
});

// ---------- 运行 ----------

(async function main() {
  let pass = 0;
  const failures = [];
  for (const t of tests) {
    try {
      await t.fn();
      pass++;
      process.stdout.write('  PASS  ' + t.name + '\n');
    } catch (e) {
      failures.push({ name: t.name, err: e });
      process.stdout.write('  FAIL  ' + t.name + '\n        ' + (e && e.message) + '\n');
    }
  }
  process.stdout.write('\n' + pass + '/' + tests.length + ' passed\n');
  if (failures.length) process.exit(1);
})();
