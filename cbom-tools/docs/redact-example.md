# Worked example: `--redact` on a five-file Python repository

This is a real run of `cbom-tools` on a five-file toy Python project rooted at
`D:\work\acme`. It shows what `--redact` changes in the generated Markdown report
and what it leaves alone.

## Toy project

```text
D:\work\acme\
  src\
    cipher.py   # AES.MODE_CBC
    hash.py     # hashlib.md5
    keys.py     # hashlib.sha256
    legacy.py   # hashlib.sha1
    sign.py     # rsa.generate_private_key
```

`src/keys.py` also contains a hardcoded placeholder string, `API_TOKEN =
"demo-token-not-a-real-secret"`. It is not printed by this report; see
"What redaction does not do" below.

## Commands run

Run from the `cbom-tools/` directory, exactly these two commands were run:

```bash
node cbom-scan.cjs --dir D:\work\acme --out D:\work\acme-cbom.json
node cbom-compliance.cjs --bom D:\work\acme-cbom.json --dir D:\work\acme --out D:\work\acme-report.redacted.md --redact
```

## Before and after one path line

When a CBOM carries an absolute evidence location such as
`D:\work\acme\src\keys.py`, `--redact` keeps only the basename:

    D:\work\acme\src\keys.py -> <redacted>/keys.py

`cbom-scan` records its own evidence locations relative to `--dir` (`src/keys.py`),
so those rows stay relative in the report below. `--redact` masks the absolute scan
root `D:\work\acme` shown in sections 1 and 6, turning it into `<redacted>`. The
same `scrubLocation()` path rewrite turns an absolute evidence location into
`<redacted>/keys.py` for BOMs that carry absolute paths (see
`test/redact.test.cjs`).

## Full report produced by the two commands

````markdown
# 密码应用合规自查报告（预览）

> 本报告由 `cbom-tools` 根据一份 CycloneDX CBOM 自动生成。它是一份**基于算法名与调用点的静态清单**，不是密评结论，不产生分数，也不能作为通过测评的证据。

## 一、基本信息

| 项 | 值 |
| --- | --- |
| BOM 生成时间 | 2027-01-01T19:15:03.244Z |
| 生成工具 | cbom-tools 0.3.8 |
| CBOM 规格 | CycloneDX 1.7 |
| 扫描根目录 | `<redacted>` |
| 路径脱敏 | 已启用：绝对路径以 `<redacted>` 代替，相对路径保留 |
| 组件数（算法数） | 5 |

## 二、口径与边界（先读这一节）

- **分类依据是算法名到策略表的映射，不是测量结论。** 依据是 GB/T 39786-2021 的要求集：密码应用应采用国家密码管理部门核准的商用密码算法。该标准按第一至第四级分章（第 6–9 章），并在物理和环境、网络和通信、设备和计算、应用和数据四个技术层面分别提出要求；本报告**不区分等级**，只做算法维度的清单。
- **量子安全维度与合规维度是两个正交的轴。** CBOM 里的 `quantumSecurity` 描述抗量子能力：`SM3`、`SM4` 在该维度标为 `weak`（Grover 折半），但它们在密评维度是**合规算法**。把两个轴读成一个，会得出「SM4 是弱算法」这种既不假也没用的结论。
- **本报告不识别密钥长度。** 扫描是文件级的：`RSA` 就是 RSA，既不是 RSA-1024，也不是 RSA-2048。若实际使用 RSA-1024，风险结论需由人工依据实际参数给出。
- **`unknown` 不是「安全」。** 它表示 CBOM 中没有该名称的元数据，需要人工确认。

## 三、三项判定

先说结论，再说依据。每一项都写明它覆盖了什么范围——密评专家最先问的不是分数，而是「你到底看了什么」。

| 判定项 | 结论 | 依据 |
| --- | --- | --- |
| 算法强度 | **高风险** | 3.1 |
| 硬编码风险 | **合规** | 3.2 |
| 加密存储边界 | **无法判定** | 3.3 |

> 结论只有四种取值：`合规`、`建议整改`、`高风险`、`无法判定`。`无法判定` 不是委婉的「通过」，而是「这个问题超出静态清单能回答的范围，必须由人接手」。

### 3.1 算法强度

**结论：高风险**

存在已废止算法 2 个（MD5/SHA-1/DES 一类）。这一类没有讨论空间：替换前不应进入测评准备。

判据：出现已废止算法即高风险；仅出现非国密算法为建议整改；元数据缺失导致无法分类时，答案是不可判定，不是通过。

### 3.2 硬编码风险

**结论：合规**

扫描 5 个文本文件，未见 PEM 私钥块。覆盖范围仅此一类：代码里的 hex/base64 密钥材料、`.env` 口令、外部配置中心不在此列。

### 3.3 加密存储边界

**结论：无法判定**

CBOM 记录的是「用了什么算法」，不记录「哪份数据落在哪里、是否加密、密钥与密文是否分离」。判定存储与传输边界需要数据分类分级、存储介质与链路清单，本工具不采集这些。

这一项要的是数据流：哪些字段属于敏感数据、落在磁盘还是内存、传输走哪条链路、密钥与密文是否同处一地。算法清单回答不了它，硬答就是编。

## 四、汇总

| 分类 | 算法数 | 出现次数 | 含义 |
| --- | ---: | ---: | --- |
| 已废止/不安全 | 2 | 2 | 已废止或已被证明不安全，任何等级下都不应继续使用。 |
| 非商用密码算法 | 3 | 4 | 未被核准的算法（国际标准算法或 PQC）。密评中通常需替换为国密算法，或按方案说明理由并申请例外。 |
| 未知（需人工确认） | 0 | 0 | CBOM 中缺少该名称的元数据，无法自动分类。 |
| 构造/技术（非算法本体） | 0 | 0 | 不是算法本体（实现技术或协议构造），合规性取决于其内部使用的算法。 |
| 合规（商用密码算法） | 0 | 0 | 已列入国家密码管理部门发布的商用密码算法，密评语境下是目标算法。 |

## 五、算法明细

「出现次数」是 CBOM 中的证据条数，不是调用点个数：同一行可能因多条匹配规则（字面量、调用参数、拼接字符串）产生多条证据。判断改哪个文件，看位置，不看数字。

| 算法 | 分类 | 载荷类型 | 出现次数 | 证据 | 首批位置 |
| --- | --- | --- | ---: | --- | --- |
| MD5 | **已废止/不安全** | hash | 1 | source-code-analysis@0.9 | src/hash.py:4 |
| SHA-1 | **已废止/不安全** | hash | 1 | source-code-analysis@0.9 | src/legacy.py:4 |
| AES-CBC | 非商用密码算法 | block-cipher | 1 | source-code-analysis@0.9 | src/cipher.py:4 |
| RSA | 非商用密码算法 | pke | 2 | source-code-analysis@0.9 | src/sign.py:1<br>src/sign.py:4 |
| SHA-256 | 非商用密码算法 | hash | 1 | source-code-analysis@0.9 | src/keys.py:4 |

## 六、疑似硬编码私钥

规则：只匹配 PEM 私钥块头（`-----BEGIN … PRIVATE KEY-----`）。命中是**文件里确实写着私钥块**这一事实，不代表该密钥仍有效或已被使用。

| 项 | 值 |
| --- | --- |
| 扫描根目录 | `<redacted>` |
| 已扫描文本文件 | 5 |
| 命中 PEM 私钥块 | 0 |

不在检测范围：散落在代码里的 hex/base64 密钥材料、`.env` 中的口令、证书（公开信息）、密钥派生逻辑。这些都需要人工审阅。

## 七、未评估项（需人工确认）

| 项目 | 为什么不在本报告内 | 建议核对方式 |
| --- | --- | --- |
| 密钥长度与参数 | 文件级扫描拿不到参数 | 逐调用点核对（如 RSA 位数、SM2 曲线） |
| 密钥生存周期 | 属 GB/T 39786-2021 附录 B 的管理要求，静态扫描看不到 | 查密钥生成、分发、更新、销毁流程与记录 |
| 随机数质量 | 取决于运行时实现 | 核对是否使用经批准的随机数发生器 |
| 密码产品认证 | 属产品资质，不是代码属性 | 核对密码模块/产品的认证证书 |
| 协议实现正确性 | 需要协议级测试 | 按接口逐项做功能与异常测试 |
| 侧信道与故障注入 | 需要实验环境（TVLA 等） | 见 `docs/research/` 下的威胁模型与测量记录 |
| 非 PEM 形式的硬编码密钥 | 检测规则只覆盖 PEM 块 | 代码审计 + 密钥管理系统盘点 |

## 八、外部约束关联（只关联，不判定）

本 CBOM 未记录可关联的曲线或 PQC 组件。没有记录不等于没有使用——曲线缺失时不做猜测，见第七节。

## 九、建议

1. **先处理已废止算法（2 个）**：这是唯一无需讨论的整改项，替换前不应进入测评准备阶段。
2. **非商用密码算法（3 个）**：按业务场景评估替换为国密算法（SM2/SM3/SM4）的可行性；确实无法替换的，在密码应用方案中写明理由与替代措施。PQC 算法属迁移路线，不能替代国密算法的合规地位。

## 十、复现

```bash
# 1) 生成 CBOM
npx cbom-tools scan --dir <path> --out cbom.json
# 2) 生成本报告
npx cbom-tools compliance --bom cbom.json --dir <path> --out 密评自查报告.md
```

本文件由机器生成，内容会随代码变化。不要把它当作固定结论引用。
````

## What redaction does not do

- It does not change file contents. `--redact` rewrites absolute path strings in the
  report fields only; the source files are untouched.
- It does not remove algorithm names, line numbers, symbols, counts or verdicts.
  Relative paths are also left as they are: `src/keys.py` is the finding, the prefix
  is the leak.
- It does not redact secrets. A secret hardcoded in the source, such as the
  placeholder `API_TOKEN` in `src/keys.py`, is still in the report body if the report
  or an excerpt quotes it. Remove or rotate the secret before sharing the report.
- It does not hide the file basename: `<redacted>/keys.py` keeps `keys.py` because the
  filename is part of the evidence.
