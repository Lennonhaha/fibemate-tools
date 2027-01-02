# 检验工作量口径草案：计量单位与判定规则

- 状态：草案，非规范，未实现，未改 workflow、spec 或 verifier。
- 日期：2027-01-02。
- 范围：Outerprise 验签证据包与 fibemate 离线证据包的独立检验成本（P3 路线图 P2）。
- 数据坐标：`fibemate-tools` `origin/main` = `f80f32a4fadc3c52f0da5ad2b391ae018571a5eb`。

## 1. 目标与非目标

本口径回答一个问题：一份冻结的证据包，在声明的检验 profile 下，独立检验方至少要完成哪些逻辑操作，以及已执行的检验是否足以支撑 `complete` 结论。

目标是确定、可复算、可做负控：

- 不依赖 CPU 型号、操作系统、运行时或机器速度系数；
- 相同输入与相同 profile 必须得到完全相同的计数与判定；
- 缺输入、未知枚举、篡改一个字节或改一个计数都必须失败，而不是给出一个看似正常的数字；
- 机器可读字段与人类叙述分离，避免 verifact 把人类文本里的时间戳或示例数字当成绑定声明。

本口径不测量：

- 物理耗时、吞吐、功耗或硬件性能；
- 密码算法的安全强度、侧信道抵抗力或实现正确性；
- 人工阅读、机构受理或法律意义上的审核工时；
- TVLA、KAT、benchmark 的测量结果。

## 2. 计量单位

### 2.1 分项计数向量

不定义一个无依据的跨类型加权总分。逻辑工作量 `W` 是分项计数向量，每个分项使用自己的自然单位，JSON 键统一带 `ops.` 前缀。

| JSON 键 | 单位 | 一个单位表示 | 必需计数来源 |
|---|---|---|---|
| `ops.sha256_block` | block | 一次 SHA-256 压缩块的等价块计数 | 明确要求 SHA-256 的字节串长度 |
| `ops.manifest_entry` | entry | 一条 manifest 条目的完整绑定检查 | manifest 条目数 |
| `ops.sig_verify_ed25519` | verify | 一次 Ed25519 分离签名验签调用 | profile 要求的 Ed25519 签名数 |
| `ops.sig_verify_mldsa87` | verify | 一次 ML-DSA-87 分离签名验签调用 | profile 要求的 ML-DSA-87 签名数 |
| `ops.token_verify` | token | 一次 TSR 令牌校验，包含解析、印记绑定与令牌签名校验 | TSR 令牌数 |
| `ops.chain_verify` | chain | 一次证书链到声明信任锚的校验 | 每个 TSR 对应一条链 |
| `ops.nonce_compare` | compare | 一次 TSQ nonce 与令牌 nonce 的比较 | 每个 TSR 对应一次比较 |

`W` 同时保留两个版本：

- `required`：由 profile 和证据包形状决定的最小必需通过数；
- `executed`：检验轨迹中实际记录的尝试数，包含通过、失败、缺失与错误。

另可给出派生字段 `total_operations = sum(executed)`。它只是操作实例合计，不是耗时、不是成本、不用于判定，也不能在混合 profile 或不同操作配比之间直接比较。

### 2.2 计数规则

1. `ops.sha256_block` 按独立 SHA-256 哈希的输入字节数计算：
   `blocks(L) = floor((L + 72) / 64)`，等价于 `ceil((L + 9) / 64)`，其中 `L` 是字节数。
   例：空串与 55 字节各 1 块，56 字节为 2 块。
   - 每个独立哈希单独计算 padding；不得把两次独立哈希拼成一次。
   - 只统计 profile 明确要求的显式 SHA-256：每个制品文件的摘要哈希、manifest 字节的印记哈希。
   - Ed25519、ML-DSA-87、TSR CMS 签名内部自带的哈希不拆开计数，已包含在对应的 `verify` 或 `token` 原子操作中。
2. `ops.manifest_entry` 每条 manifest 条目计 1，包括重复条目；文件缺失时仍计入一次尝试，结果记为 `missing`，不得因为失败而把该条目从工作量中删掉。
3. `ops.sig_verify_ed25519` 与 `ops.sig_verify_mldsa87` 每次验签调用各计 1，不因签名长度、参数集内部运算或提前失败而增减。两种算法分列，不合并成同一个键。
4. `ops.token_verify` 每个 TSR 计 1，作为原子操作；令牌内部的 CMS/TST 签名算法不按算法展开。
5. `ops.chain_verify` 每条令牌对应一次链校验；证书数量不另立分项，链长度写入轨迹元数据。
6. `ops.nonce_compare` 每个 TSR 与对应 TSQ 比较一次；缺失 TSQ 时必需计数仍为 1，轨迹结果记为 `missing`。
7. 不统计纯解析、I/O、复制、日志、界面渲染或重试等待；重试产生的额外验签或哈希调用计入 `executed`，并在 `overhead = executed - required` 中体现。
8. 所有计数必须是非负 JSON 安全整数。负数、小数、字符串数字、超出安全整数范围或未知 `ops.*` 键均视为形状错误，不得静默忽略。

### 2.3 本地速率（可选，不进入判定）

对应 Outerprise 的 `local velocity`，本口径允许在机器可读产物的独立字段中附带：

- `local_velocity`：每个操作类型在本机、本实现、本运行时下实测的 `ops/s`，按类型分列；
- `local_measurement`：坐标信息，包括实现 commit、运行时版本、样本次数与测量耗时；
- `t_local_estimate_seconds = sum(executed[op] / velocity[op])`。

约束：

- 本地速率只能用于同机估算实际耗时，不是通用硬件系数，不得写成跨机器常数。
- 核心判定只使用 `required`、`executed` 与检查结果；本地速率缺失、波动或被篡改都不能改变 `complete/partial/invalid/unverifiable/no_conclusion`。
- 缺少任一已执行类型的速率时，`t_local_estimate_seconds` 输出 `null`，不得用其他类型的速率代替。
- `local_velocity` 缺失指该键在 JSON 中不出现，不是 `null`、不是 `0`、也不是空对象；`null`、`0`、空对象或非正/非有限速率均按形状错误处理，返回 `no_conclusion`，不得当作“未提供本地速率”。
- 本地速率不得进入 verifact 可比数值断言；若必须出现，只能放在机器可读字段并通过显式 scope 引用。

### 2.4 机器可读与人类叙述

- 规范产物是 JSON；核心字段至少包括 `schema`、`profile_id`、`profile_version`、`subject_digest`、`required`、`executed`、`outcomes`、`state`、`exit_code`。
- 每次运行的计数、时间戳、verifier 版本只写入 JSON，不写进人类可读报告正文。
- 人类文档只定义单位、公式规则和合成夹具示例；示例必须标注 `synthetic`，不得被当作某次真实检验结果。
- 真实结果的引用必须带坐标：`subject_digest + profile_version + schema + verifier commit`。没有坐标的数字不构成工作量声明。

## 3. 判定规则

### 3.1 形状检查（先于任何数字）

测量函数先执行形状检查，任一项失败立即返回 `no_conclusion`，退出码 2，只输出原因，不输出工作量数字：

1. 输入可解析，schema、profile_id、profile_version 与受支持的 profile 完全匹配；
2. `subject_digest` 存在且格式合法，并与待检包绑定；
3. 必需分项和已执行分项只含已定义 `ops.*` 键；出现未知键即失败；
4. 所有计数均为非负 JSON 安全整数；必需类型不得为负或缺失；
5. profile 声明的必需检查类型不得为空集；必填签名或绑定类型的必需计数为 0 时判形状错误；
6. 轨迹事件只允许已知操作类型与已知结果枚举（`pass`、`fail`、`missing`、`error`）。

### 3.2 状态与退出码

判定优先级从高到低：

| 优先级 | 状态 | 退出码 | 条件 |
|---|---|---|---|
| 1 | `no_conclusion` | 2 | 形状、profile、枚举或范围检查失败；无结论，不打印数字 |
| 2 | `invalid` | 1 | 任一已执行的必需检查结果为 `fail` 或 `error` |
| 3 | `unverifiable` | 3 | 必需输入缺失、不可解析，或轨迹缺少对应输入而无法判断 |
| 4 | `partial` | 1 | 输入齐全、已执行检查均通过，但存在必需检查未执行或 `missing` |
| 5 | `complete` | 0 | 所有必需检查均已通过，`passed[op] >= required[op]`，无 `fail`、`error`、`missing` |

补充规则：

- 一次必需检查失败后重试通过，不洗白为 `complete`；v1 中任何 `fail` 或 `error` 都保持 `invalid`。
- 证据包缺少 CA、TSQ、签名或公钥时是 `unverifiable`，不是 `partial`，也不是 `invalid`。
- `partial` 只能写“部分检验”，不得写“已检验通过”或“complete”。
- 任何状态都不得把 `no_conclusion` 的数字当作 0 工作量输出。

### 3.3 声明一致性与可比性

1. 工作量声明必须带 `profile_version` 与 `subject_digest`，并列出完整分项计数；声明值由同一纯函数从规范输入重算后逐项精确比较，无容差。
2. 任一分项计数不一致，或 `state`/`exit_code` 不一致，判 `drift`，退出码 1。
3. 两个 profile 版本不同，或必需操作集合不同，不能比较大小或相减，状态为 `unbound`；不得把差异解释为回归。
4. 人类文本中出现计数但没有对应机器可读字段与坐标时，是 `unbound`；不得靠 wall time、`total_operations` 或本地速率反推逻辑工作量。
5. 同一 `subject_digest`、同一 `profile_version`、同一 verifier commit 下，重算结果必须逐字节一致。

### 3.4 本地速率判定边界

- `local_velocity` 缺失表示该键不出现（不是 `null`、不是 `0`），不导致主状态失败，只使 `t_local_estimate_seconds` 为 `null`；`local_velocity` 为 `null`、`0` 或空对象是形状错误，返回 `no_conclusion`，不得按“缺失”放行。
- `local_velocity` 改动不改变 `required`、`executed`、`state` 或退出码；若声称改变，按 `drift` 处理。
- 本地估算时间只允许附带 `local_measurement` 坐标与样本量，不得单独作为跨机构比较或验收阈值。

### 3.5 负控与实现期单测矩阵

实现纯函数时至少覆盖以下用例，且每个用例必须断言退出码与状态，不能只断言打印文本：

| 用例 | 输入变化 | 期望 |
|---|---|---|
| 基线 | 合法 profile、完整输入、全部通过 | `complete`，退出码 0，计数与夹具一致 |
| 字节篡改 | 翻转一个制品字节 | `invalid`，退出码 1 |
| 签名缺失 | 删除一个必需签名调用或输入 | `unverifiable`，退出码 3 |
| 缺 CA/TSQ | 删除必需 CA 或 TSQ | `unverifiable`，退出码 3 |
| 少执行一项 | 轨迹缺少一个必需检查但输入齐全 | `partial`，退出码 1，不得 0 |
| 计数加一 | 声明中任一计数加 1 | `drift`，退出码 1 |
| 未知计数键 | 添加 `ops.unknown` | `no_conclusion`，退出码 2，不输出数字 |
| 未知 profile | 改 `profile_version` | `no_conclusion`，退出码 2 |
| 未知事件结果 | 结果改为未定义枚举 | `no_conclusion`，退出码 2 |
| 负数/小数/字符串计数 | 任一分项改成 `-1`、`1.5` 或 `"1"` | `no_conclusion`，退出码 2 |
| 必需类型为零 | 必需签名计数改为 0 | `no_conclusion`，退出码 2 |
| 哈希块边界 | `L` 取 0、55、56、64、119、120 字节 | 块数依次符合公式 |
| 速率缺失 | 删除 `local_velocity` 键（不出现该键，非 `null`/非 `0`） | 主状态不变，`t_local_estimate_seconds` 为 `null` |
| 速率篡改 | 改大或改小本地速率 | 主状态与退出码不变 |

### 3.6 实现边界（后续独立授权）

- 核心计量与判定应写成无 I/O 的纯函数，I/O 与 JSON 读写放在 CLI 外壳；
- 纯函数至少包含：必需计数计算、轨迹聚合、状态判定、声明一致性比较；
- 不建议把口径直接塞进现有 `verify-evidence.cjs` 的 verdict 字符串；两者输出保持分离，再由显式绑定层组合；
- 本次只起草口径，不改 `verifact`、不改 `verify-evidence.cjs`、不新增 workflow、不改 ruleset。

## 4. 与 verifact 六态的映射

verifact 的六态是单条 claim 的判定；本口径的五态是整个 profile 的聚合判定。两者不能互相替代：`drift 0` 不等于 `complete`，`unbound` 也不能直接读成 `unverifiable`。

### 4.1 verifact 六态 → 本口径

| verifact 状态 | 语义（`verifact/src/core/resolve.js`） | 在本口径中的对应 | 对聚合状态的影响 |
|---|---|---|---|
| `verified` | 文档值与产出物在容差内一致 | 一条必需检查的结果为 `pass` | 只有全部必需检查均为 `pass` 才可聚合为 `complete`；单独出现不足以判 `complete` |
| `drift` | 绑定成功但数值超出容差 | 一条必需检查的结果为 `fail` | 直接判 `invalid`（退出码 1）；不得降级为 `partial`，重试通过也不洗白 |
| `ambiguous` | 多个候选冲突，或跨模块同名键无法确定 | 无法确定 scope/候选，属于 `no_conclusion` | `no_conclusion`（退出码 2），不打印工作量数字；绝不转成 `drift` |
| `unbound` | 产出物里没有可比条目（证据包本身完整） | 必需检查未执行或缺失，结果记为 `missing` | 输入齐全时判 `partial`（退出码 1），不是 `unverifiable`；若同时缺必需输入，才按 `unverifiable` 处理 |
| `ref-found` | 引用型实体存在于扫描范围 | 引用存在性检查为 `pass` | 只能支撑引用存在性这一项；若 profile 还要求数值/摘要检查而未执行，仍为 `partial`，不得因它单独判 `complete` |
| `ref-missing` | 引用型实体不在扫描范围 | 必需引用缺失，属于必需输入缺失 | 判 `unverifiable`（退出码 3）；不作为 `drift`，也不静默当作 `partial` 或 `complete` |

补充规则：

- `unbound` 与 `unverifiable` 必须分开：`unbound` 是证据在但没有可比条目，`unverifiable` 是证据包不完整（缺 CA、缺令牌、缺引用实体、不可解析等）；两者不得互相折叠。
- `verified` 与 `ref-found` 都是 `pass` 信号，但只覆盖各自的操作类型；聚合仍以 `required` 集合是否全部执行并通过为准。
- `ambiguous` 只在单条 claim 的候选/scope 无法决定时出现；若形状、profile、枚举或范围检查在聚合前已失败，直接 `no_conclusion`，不得调用六态判定。
- 门禁默认仍只对 `invalid`（含 `drift`）失败；`partial`、`unverifiable`、`no_conclusion` 均不得被表述为 `complete`。
