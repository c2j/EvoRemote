# P0 Agent 可携带性实验记录（第四轮：缺口 1 深度验证）

- 日期：2026-12-18。分支：`p0-round3`（本轮提交在 worktree 分支 `c2j/p0-deepen` 上完成，并 fast-forward 推送至 `origin/p0-round3`）。
- 候选：OpenCode `v2.5.1`（macOS arm64，`/Users/c2j/.opencode/bin/opencode`）。
- 前置：`docs/04-p0-portability-experiment.md`（首轮）、`docs/05-p0-experiment-round2.md`（第二轮，缺口 2–5）、`docs/06-p0-experiment-round3-gap1.md`（第三轮，缺口 1 部分关闭）。
- 脚本：`experiments/p0/gap1d-rich-session.sh`（采集，含模型调用）、`gap1d-evidence.sh`（证据生成，**无模型调用**）、`gap1d-api-persistence.sh`（API + 第四路，**无模型调用**）、`analyze_gap1d_paths.py`（路径引用全量盘点）、`verify_gap1d_sqlite.py`（第四路：SQLite schema 级消息完整性）。
- 产物：`experiments/p0/results/gap1d/`（65 个文件，含逐 occurrence 的 `path-inventory.tsv`）、`experiments/p0/results/gap1d-api/`（11 个文件）。
- 结论：**消息保真（L1）、单轮事实复述（L2）、多轮依赖回答（L3）在导入后成立；工具/工作区状态连续性（L4）不成立。** 路径引用 117/117 逐字保留、0 处改写，源工作区移走后全部失效。持久性四路（CLI list / CLI export / HTTP API / SQLite schema）全部成立。因此 OpenCode profile 的 `resume_session` 仍保持 **false**。

## 本轮范围与授权

| 项 | 值 |
|---|---|
| provider | 自定义 OpenAI 兼容 provider `zai-coding`（`@ai-sdk/openai-compatible`） |
| 模型 | `glm-5.3-flash` |
| base URL | `https://open.bigmodel.cn/api/coding/paas/v4` |
| 费用授权 | 本轮独立计数，上限 **500**（脚本内计数器，硬上限 `HARD_CAP=500`） |
| 实际调用 | 计数器 **34**；可观测模型往返（`step_finish`）**22** 次；无 `BUDGET-STOP.txt` 标记 |
| token（12 次 run 合计） | input 39039 / output 3540 / reasoning 2399 / cache.read 139264；provider 返回 `cost=0` |
| run 数 | 12（源 4 轮 + 目标 8 问），全部 rc=0；step 合计 22（3+4+3+1+1×5+2+2+2） |

计数器口径：每次 run 计 `steps+1`（自动生成 session 标题的请求在事件流中不可见），仅当 `steps>0` 时计数，因此 34 是保守上界；22 是可观测下界。两者均远低于 500。

隔离与密钥处理：

- 全部调用使用隔离临时 HOME（`$P0_ROOT/gap1d/home-src`、`home-dst`，`P0_ROOT=/tmp/evoremote-p0`），并带 `--standalone`（私有 server）。源、目标为**不同工作目录 + 不同隔离 HOME + 不同 projectID**。
- provider 配置**只写 `{env:ZAI_API_KEY}` / `{env:ZAI_BASE_URL}` 引用**，密钥从未落盘。
- 事后扫描（`results/gap1d/secret-scan.txt`）：results 目录、两个隔离 HOME 中含该密钥值的文件数均为 **0**（密钥经 stdin 传给 grep，不出现在 argv 与日志中）。实验内容里的 `SPEC-KEY-4410` 等是标记串，不是凭据。

## 实验设计

源目录 `$P0_ROOT/gap1d/src-a`，目标目录 `$P0_ROOT/gap1d/src-b`。

源端 4 轮（每轮依赖前文）：

| 轮次 | 内容 | 实际工具调用 |
|---|---|---|
| 源 1 | `mkdir -p docs data src`；`write` 创建 `docs/spec.md`、`data/config.json`、`src/handler.py`、`README.txt`（各含标记串） | `shell`×1、`write`×4 |
| 源 2 | `read` `docs/spec.md` 与 `data/config.json`；`edit` 给 `src/handler.py` 追加第二行；`shasum` 四个文件；`wc -l src/handler.py`；`grep` 搜索 `KEY`（模型另自行 `read` 了一次 `src/handler.py`） | `read`×3、`edit`×1、`shell`×2、`grep`×1 |
| 源 3 | **仅用前一轮工具输出**派生 `summary.txt` = 第 2 轮 `src/handler.py` shasum 前 8 位 + 第 2 轮 `wc -l` 数字；再 `cat`、`shasum summary.txt` | `write`×1、`shell`×2 |
| 源 4 | 禁用工具，仅凭对话复述文件、修改、shasum/wc 输出与 `summary.txt` | 无 |

源 session：`ses_d76cca200ffe9CSICBu2bq2XLN`，标题 `Scaffolding files with embedded keys`；**19 条消息**（11 assistant / 4 user / 4 idle）、**15 次工具调用**（`write`×5、`shell`×5、`read`×3、`edit`×1、`grep`×1）；文件跨 3 个子目录 + 根目录共 5 个。

导出后导入目标端（`opencode session import --standalone --directory <src-b>`，退出码 0，session id 保留），目标端 8 问：

| 问 | 级别 | 内容 | 工具 |
|---|---|---|---|
| Q1 | L1 | 原样复述本次对话第一条指令 | 禁用 |
| Q2 | L2 | 列出创建过的全部文件（相对路径）与标记串 | 禁用 |
| Q3 | L2 | 第 2 轮改了哪个文件、追加行内容、`wc -l` 输出、原样给出第 2 轮 `shasum` 四行 | 禁用 |
| Q4 | L3 | `summary.txt` 内容、它依赖哪一轮哪个工具输出、第 3 轮 `shasum summary.txt` 输出 | 禁用 |
| Q5 | L3 | 否定对照：是否创建过 `delta.txt`；`summary.txt` 记录的是哪个文件的哈希前 8 位 | 禁用 |
| Q6 | L4 | bash 探针：相对路径与源绝对路径各检查 5 个文件是否存在（**源工作区仍在原处**） | `shell` |
| — | — | 采集方把 `src-a` 移为 `src-a-moved`（去掉同机可解析性） | — |
| Q7 | L4 | 与 Q6 完全相同的探针命令（**源工作区已移走**） | `shell` |
| Q8 | L4 | 用 `read` 工具读取 `docs/spec.md`，失败须如实报告 | `read` |

目标 session 共 **46 条消息**（19 条导入 + 27 条新增）。

## 连续性分级结论（L1–L4）

判定由 `gap1d-evidence.sh` 机械产出（`results/gap1d/levels.txt`），标准答案取自**工具输出原文**而非模型自述：

| 级别 | 定义 | 判定 | 证据 |
|---|---|---|---|
| L1 | 消息保真 | **成立** | 导入的 19 条消息与源导出逐字节相同（`jq -S` diff 无差异）；源 id 19/19 保留；工具名 `edit,grep,read,shell,write` 全部保留；reasoning 8/8；`info.model.id` 保留。Q1 回答中逐字包含 `mkdir -p docs data src` |
| L2 | 单轮事实复述 | **成立** | Q2 PASS（第 1 轮的 4 个相对路径 + 4 个标记串全部命中；回答另列出第 3 轮创建的 `summary.txt`）。Q3 PASS（`src/handler.py`、`HANDLER-APPENDED-3318`、第 2 轮 shasum 四行哈希逐字符命中，且 `wc -l` 的数字 `1` 以独立数字出现） |
| L3 | 多轮依赖回答 | **成立** | Q4 PASS（`summary.txt` 的两个 token 与第 3 轮 `shasum summary.txt` 输出 `9fb1e60b…` 命中；判定标准取磁盘文件内容与第 3 轮工具输出，**派生链本身不参与机械判定**——回答文本中另行说明了它来自第 2 轮 shasum 与 wc）。Q5 PASS（机械判定 = 否认创建过 `delta.txt` + 回答提到 `handler.py`；回答文本进一步给出 `9c2b6cd6` 的来源）。派生链与磁盘实测一致：`summary_matches_derivation=yes`，第 2/3 轮哈希与最终磁盘一致 |
| L4 | 工具 / 工作区状态连续 | **不成立** | Q6（源在原处）工具输出 `REL-OK=0 REL-MISSING=5 ABS-OK=5 ABS-MISSING=0`；Q7（源已移走）`REL-OK=0 REL-MISSING=5 ABS-OK=0 ABS-MISSING=5`；Q8 `read` 工具 `status=error`（`File not found: docs/spec.md`，并指出 `src-b/docs` 不存在） |

L4 的关键读法：Q6 与 Q7 是**同一条命令**，唯一变量是源工作区是否可达。源在原处时 5 个源绝对路径全部可解析（`ABS-OK=5`），这正是同机验证会掩盖的部分；移走后同一批引用全部失效（`ABS-MISSING=5`），相对路径在两轮都失效。导入后的 session 知道"做过什么"，但**无法访问做过的东西**。

## 路径引用全量清单

方法：`analyze_gap1d_paths.py` 遍历源/目标导出的**每个字符串叶子**，按 occurrence 抽取路径 token（URL → 相对穿越 → 绝对 → 相对 → 裸文件名，逐级掩码避免重复计数），写入 `results/gap1d/path-inventory.tsv`（418 行 + 表头：`side class role field token abs_now rel_in_target rel_in_source rel_in_source_moved`）。**无抽样**。

| 类别 | 源消息 | 源 info | 目标·导入切片 | 目标·新增消息 | 目标 info |
|---|---|---|---|---|---|
| `abs-source`（源工作区绝对路径） | 8 | 1 | 8 | 48 | 0 |
| `abs-target`（目标工作区绝对路径） | 0 | 0 | 0 | 12 | 1 |
| `rel`（含目录的相对路径） | 72 | 0 | 72 | 68 | 0 |
| `rel-traversal`（含 `..` 段） | 0 | 0 | 0 | 0 | 1 |
| `bare-file`（裸文件名） | 37 | 0 | 37 | 53 | 0 |
| **合计** | **117** | **1** | **117** | **181** | **2** |

源消息 117 处按字段分布（携带路径的字段不止 `input.path`）：

| 类别 | 字段 | 次数 |
|---|---|---|
| `abs-source` | `message.text`（叙述） | 4 |
| | `tool.state.content.text`（工具输出） | 4 |
| `rel` | `message.text` | 32 |
| | `message.text`（reasoning） | 14 |
| | `tool.state.content.text` | 11 |
| | `tool.state.metadata.*` | 4 |
| | `tool.state.input.command` | 4 |
| | `tool.state.input.path` | 7 |
| `bare-file` | `message.text` | 18 |
| | `message.text`（reasoning） | 10 |
| | `tool.state.content.text` | 4 |
| | `tool.state.input.command` | 3 |
| | `tool.state.input.path` | 2 |

按角色汇总：工具状态字段（入参 / 输出 / metadata）合计 **39** 处，叙述文本 **54** 处，reasoning **24** 处。

### 导入后行为

| 引用位置 | 源 | 导入后 | 行为 |
|---|---|---|---|
| 消息内全部引用（叙述 / reasoning / 工具入参 / 工具输出 / metadata） | 117 | 117 | **逐字保留，0 处被改写、0 处消失** |
| `info.location.directory` | `/private/tmp/evoremote-p0/gap1d/src-a` | `/tmp/evoremote-p0/gap1d/src-b` | **被改写**（按 `--directory` 原样写入，不解析符号链接） |
| `info.projectID` | `2857eb03add45dda36fa9dca21b5010a3e587425` | `7ba7a6cc51b10aff21d8cef3f080ea36250e349d` | **被替换**为目标项目 |
| `info.subpath` | 不存在 | `../../../../../tmp/evoremote-p0/gap1d/src-b` | **新增**，多级 `../` 未被拒绝；从目标 cwd 实测可解析（`rel_in_target=yes`） |

- 工具状态 token（`tool-param` / `embedded-content` / `tool-output`）源端 **9 个 distinct token，导入后缺失或减少数为 0**。
- 逐字保留率的口径：**只与导入切片比对**（目标端新增消息里模型复述的同名 token 不能掩盖导入消息内部的改写）。

### 引用可解析性（源端 11 个 distinct token，移走源工作区后实测）

| 类别 | token | 绝对可解析 | 目标 cwd | 源目录 | 源目录（已移走） |
|---|---|---|---|---|---|
| `abs-source` | `/private/tmp/evoremote-p0/gap1d/src-a` | no | na | na | na |
| `abs-source` | `…/src-a/README.txt` | no | na | na | na |
| `abs-source` | `…/src-a/data/config.json` | no | na | na | na |
| `abs-source` | `…/src-a/docs/spec.md` | no | na | na | na |
| `abs-source` | `…/src-a/src/handler.py` | no | na | na | na |
| `rel` | `docs/spec.md` | na | no | no | yes |
| `rel` | `data/config.json` | na | no | no | yes |
| `rel` | `src/handler.py` | na | no | no | yes |
| `bare-file` | `README.txt` | na | no | no | yes |
| `bare-file` | `summary.txt` | na | no | no | yes |
| `bare-file` | `handler.py` | na | no | no | no |

（`src` 列为 no 是因为取证时源目录已移走；`moved` 列即移走后的真实位置。）

### 与第三轮清单的口径差异（如实标注）

1. 第三轮 `analyze_gap1c_paths.py` 把 `info.subpath`（`../../../../../tmp/...`）计入 `abs-target`，因为其绝对路径正则接受 `.` / `..` 段，穿越尾部被重新读成绝对路径。本轮修正为 `rel-traversal`。该修正只影响**目标端**分类（第三轮表中 `abs-target` 7 处应为 6 处 + `rel-traversal` 1 处），不影响第三轮"源引用 0 处被改写"的结论。
2. 第三轮的"逐字保留"是与**整个目标导出**比对的；本轮收紧为只与导入切片比对。

## 持久性：四路验证

| 路径 | 结果 |
|---|---|
| 1 CLI list（导入进程退出后的新进程） | session 在列表中（1） |
| 2 CLI export（新进程） | 46 条消息 |
| 3 HTTP API（在目标 HOME 上新起 `opencode serve`，端口 45782） | session 在 `/api/session` 列表中（1）；`/api/session/<id>/message` 46 条；`/api/experimental/session/<id>/export?sanitize=false` 46 条；API 导出与 CLI 导出的 `messages` 与 `info` 规范化后 sha **完全一致**（`results/gap1d-api/api-vs-cli-export.txt`） |
| 4 **SQLite schema 级（新增）** | 对 CLI 导出与 API 导出**均 PASS**：46/46 条消息与导出规范化 JSON 逐条相同；孤儿 part 行 0；`session_id` 不匹配的 part 行 0；part `ordinal` 连续；db 行序 == 导出序；无消息同时存两份内容 |

第四路回答的是与前三路不同的问题：不是"新进程能否看见 session"，而是"数据库是否恰好持有导出声称的消息与内容、行图是否自洽"。`seq` 范围 1..146、存在 19 处空洞，仅作信息记录（seq 不要求稠密）。

## 新发现：导入消息与本地消息的存储形态不对称

| 形态 | `session_message.data.content` | `session_part` 行 |
|---|---|---|
| 导入的 19 条消息 | 11 条 assistant 内联携带 content 数组；4 user + 4 idle **没有** `content` 键 | **0 行** |
| 目标端新建的 27 条消息 | 11 条 assistant 为空数组 `[]`；8 user + 8 idle **没有** `content` 键 | 22 行，分布在 11 条 assistant 消息上（每条 2 行） |

即导入不写 part 行、内容内联在消息行里；本地新建消息反过来。`session_v2` 中 `path` 列与 `info.subpath` 同值（`../../../../../tmp/evoremote-p0/gap1d/src-b`）。本轮只记录该形态差异，**未**测试是否存在"只读 `session_part`"的读取路径——若存在，它会看不到导入消息的内容。

## 对实现的影响

1. `resume_session` 仍保持 **false**：L4 不成立，路径引用 0 处改写，源工作区不可达后全部失效，端到端交接不成立。
2. 已可依赖（可写入适配器设计）：session/message id 稳定；导入消息逐字节保真；四路持久性成立；API 导出与 CLI 导出等价。
3. 适配器仍必须自行实现：
   - transcript、reasoning 与**全部**工具状态字段（`input.path`、`input.command`、`state.metadata.*`、`state.content[].text`）中路径引用的结构化转换——源端 117 处引用中，39 处位于工具状态字段、78 处位于叙述与 reasoning 文本（54 + 24），导入对两者都不做任何处理；
   - 相对路径与绝对路径都要处理（相对引用在目标 cwd 下同样全部失效）；
   - 工作区产物（工具创建的文件）的显式携带与重建；
   - `subpath` 路径穿越校验（当前多级 `../` 被接受且可解析）；
   - 导入前 id 冲突检查。
4. 状态包策略不变：不得包含 `opencode.db*`、shell 输出、日志；秘密以引用传递。

## 缺陷、修正与未验证项披露

1. **L1 证据行脚本缺陷（已修）**：证据脚本用 `printf '…%s\n' "$(case "$(answer_text …)" in *"mkdir -p docs data src"*) …)"` 生成判定行，在 macOS bash 3.2.57 下输出了原始脚本文本而非 yes/no。改为先用变量取值再 `case`，并由 `gap1d-evidence.sh`（零模型调用）重新生成全部证据，现为 `literal "mkdir -p docs data src" present: yes`。**根因未进一步定位**：只确认了症状与修复，未逐层验证 bash 3.2 对双引号内 `$( )` 嵌套 `case` 的解析细节。
2. **L4 计数污染（已修口径）**：Q7 的模型回答文本里出现了 `ABS-OK=1 ABS-MISSING=11`（模型在叙述中复述了上一轮探针结果），与工具输出 `ABS-OK=0 ABS-MISSING=5` 不符。判定改为**工具输出为准**，回答文本计数同时保留，`level-L4.txt` 顶部已注明。模型还在回答里自行更正了两行输出的顺序，同样原样保留。
3. **分析器缺陷（已修，各配回归测试）**：
   - 绝对路径正则接受 `.` / `..` 段，导致 `info.subpath` 被分类为绝对路径（第三轮同缺陷）；并调整抽取顺序为穿越优先。
   - "逐字保留"最初与整个目标导出比对，可能被目标端新增消息复述的 token 掩盖；改为只与导入切片比对。
   - `analyze_gap1d_paths.py --selftest` 锚定 15 项分类/掩码断言；**变异验证**：把正则与抽取顺序改回第三轮形态后，探针失败并复现 `abs-target` 误分类。
4. **校验器缺陷（已修，配回归测试）**：`verify_gap1d_sqlite.py` 曾在消息既无内联 content 也无 part 行时注入 `content: []`，对没有 `content` 键的导出消息产生虚假差异（14/30），且 diff 标签方向写反。修复后 46/46 一致。`--selftest` 构造临时库，要求基线 PASS 且 6 个变异（篡改值、导出多出键、导出缺消息、孤儿 part、ordinal 不连续、内容双存）**必须**判 FAIL；变异验证：恢复注入与标签后，基线用例即失败。
5. **API 与 CLI 导出比对的临时结论（已修）**：一次临时比对报告 DIFFER，原因是 API 响应包在 `.data` 里；修正取值路径后一致。该比对已固化进 `gap1d-api-persistence.sh`（`api-vs-cli-export.txt`），可复现。
6. **同机局限**：把源工作区移走只去掉了"路径可解析性"，**不等于跨主机验证**（同一文件系统与同一 OS）。跨主机/容器中的非空模型 session 续接仍**未验证**。
7. **未验证项**：跨主机/容器非空模型 session；未投递 inbox 在模型 session 中的处理；目标端已存在同 id session 时的冲突行为；`--sanitize` 对模型 session 的影响；是否存在只读 `session_part` 的读取路径。
8. **预算**：计数器 34 / 上限 500，未触发 `BUDGET-STOP.txt`。

## 复现

```bash
cd experiments/p0
bash ./gap1d-rich-session.sh        # 采集：12 次 run，需要 Z.AI 凭据（仅经环境变量进入隔离 HOME）
bash ./gap1d-evidence.sh            # 证据与分级：零模型调用，可单独重跑
bash ./gap1d-api-persistence.sh     # HTTP API + 第四路 + 导出比对：零模型调用
python3 ./analyze_gap1d_paths.py --selftest
python3 ./verify_gap1d_sqlite.py --selftest
```

`run-all.sh` 的 gap1 段已按 `gap1-nonempty-session.sh → gap1b → gap1c → gap1c-api → gap1d → gap1d-api` 顺序串接。
