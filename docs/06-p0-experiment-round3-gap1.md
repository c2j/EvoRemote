# P0 Agent 可携带性实验记录（第三轮：缺口 1）

- 日期：2026-12-18。分支：`c2j/p0-round3`（未推送）。
- 候选：OpenCode `v2.5.1`（macOS arm64，`/Users/c2j/.opencode/bin/opencode`）。
- 前置：`docs/04-p0-portability-experiment.md`（首轮）、`docs/05-p0-experiment-round2.md`（第二轮，缺口 2–5）。
- 脚本：`experiments/p0/gap1-nonempty-session.sh`、`experiments/p0/gap1b-api-persistence.sh`；产物：`experiments/p0/results/gap1/`、`results/gap1b/`。
- 结论：**缺口 1 的"导出 / 导入 / 上下文连续性 / 持久性"在同机、跨工作目录、跨隔离 HOME 条件下成立并已实测；跨主机与工具（工作区）状态连续性仍不成立。** 因此 P0 部分推进，但 OpenCode profile 的 `resume_session` 仍保持 **false**。

## 本轮范围与授权

| 项 | 值 |
|---|---|
| provider | 自定义 OpenAI 兼容 provider `zai-coding`（`@ai-sdk/openai-compatible`） |
| 模型 | `glm-5.3-flash` |
| base URL | `https://open.bigmodel.cn/api/coding/paas/v4` |
| 费用授权 | `LLM_CALL_BUDGET=50`（硬上限，脚本内计数器） |
| 实际调用 | 计数器 **12**（保守上界）；可观测模型往返（`step_finish`）**8** 次 |
| token（脚本 4 次 run 合计） | input 11518 / output 446 / reasoning 655 / cache.read 24256；provider 返回 `cost=0` |
| token（含脚本外 1 次探针） | input 16217 / output 450 / reasoning 665 / cache.read 24256 |

隔离与密钥处理：

- 全部调用使用隔离临时 HOME（`$P0_ROOT/gap1/home-src`、`home-dst`，`P0_ROOT=/tmp/evoremote-p0`），并带 `--standalone`（私有 server，不触碰机器全局托管服务；实测用户自有服务仍在 `127.0.0.1:49374` 监听，未被本实验影响）。
- provider 配置**只写 `{env:ZAI_API_KEY}` / `{env:ZAI_BASE_URL}` 引用**，密钥从未落盘。
- 事后扫描：results 目录、两个隔离 HOME、整个仓库 worktree 中含该密钥值的文件数均为 **0**（密钥通过 stdin 传给 grep，不出现在 argv 与日志中）。

## 步骤与实测结果

源端：`/private/tmp/evoremote-p0/gap1/src-a`（HOME `home-src`）；目标端：`/tmp/evoremote-p0/gap1/src-b`（HOME `home-dst`，**不同工作目录 + 不同隔离 HOME + 不同 projectID**）。

| 步骤 | 命令 | 结果 |
|---|---|---|
| 1 非空真实 session（第 1 轮） | `opencode run --standalone --auto --model zai-coding/glm-5.3-flash` | 成功；模型调用 `write` 工具创建 `continuity-probe.txt`，磁盘实测内容 `EVOREMOTE-P0-GAP1`；模型自述写入 `/private/tmp/.../src-a/continuity-probe.txt` |
| 1 第 2 轮 | 同上 + `--session <id>` | 成功；模型调用 `read` 与 `shell(pwd)`，回读内容与磁盘一致，`pwd=/tmp/evoremote-p0/gap1/src-a` |
| 2 导出 | `opencode session export --standalone <id>` | 成功；裸 payload，8765 字节，8 条消息，含工具状态 |
| 3 导入 | `opencode session import --standalone --directory <src-b> <file>` | 退出码 0，`Imported session: ses_d77c15da0ffe0m1E5x3z1pO1vV`；session id 保留 |
| 4 连续性 | 导入后的 session 继续 `opencode run`，prompt 明确禁止读文件/执行命令 | **成功**：模型仅凭历史回答出文件名 `continuity-probe.txt`、绝对路径 `/private/tmp/.../src-a/continuity-probe.txt`、内容 `EVOREMOTE-P0-GAP1` |
| 5 工具/路径 | 同一 session 要求执行 `pwd; ls -1; test -f …` | 输出 `/tmp/evoremote-p0/gap1/src-b`、目录为空、`MISSING`；执行跟随导入后的位置，源工作区文件不在目标目录 |
| 6 持久性 | 导入进程退出后，新进程 `session list --standalone --format json` | 包含该 session（`projectId` 变为目标项目，`directory=/tmp/.../src-b`） |
| 6 持久性（工作后） | 全部 run 结束后再起新进程 list + export | 仍可见；导出 16221 字节、15 条消息 |
| 6 持久性（HTTP API） | `gap1b`：在同一目标 HOME 上新起 `opencode serve`，`GET /api/session`、`/api/session/<id>/message`、export | 全部成功：session 在列表中、15 条消息、export 15 条消息 |
| 6 持久性（DB） | 对目标 HOME 的 `opencode.db` 只读查询 | `session_v2=1`、`session_message=15`、`session_part=6` |

### 消息与工具状态保真度

| 检查 | 结果 |
|---|---|
| 源 8 条消息 id | 目标导出中 8/8 保留，新增 7 条来自目标端两轮对话 |
| 导入的 8 条消息内容 | 与源导出 **逐字节相同**（`jq -S` 规范化后 diff 无差异） |
| 工具名 | `write` / `read` / `shell` 均保留（`name` 字段） |
| reasoning | 保留（含模型对工作目录的推理文本） |
| `info.model` | 保留（`zai-coding/glm-5.3-flash`） |

### 路径引用检查（如实记录）

| 字段 | 源导出 | 目标导出 |
|---|---|---|
| `info.location.directory` | `/private/tmp/evoremote-p0/gap1/src-a` | **被改写**为 `/tmp/evoremote-p0/gap1/src-b`（按 `--directory` 原样写入，不解析符号链接） |
| `info.projectID` | `be0f870c…` | **被替换**为目标项目 `66ed7a96…` |
| `info.subpath` | 不存在 | **新增** `../../../../../tmp/evoremote-p0/gap1/src-b`（多级 `../` 未被拒绝） |
| transcript / 工具状态中的源目录 | 9 处（含 `state.input.path`、`state.content[].text`、消息文本） | **13 处全部原样保留，0 处被改写** |
| 目标目录字符串 | 0 处 | 7 处（`info.location.directory`、`info.subpath`、目标端新消息） |

结论与第二轮缺口 2 一致并得到模型 session 的实测确认：**导入只改写 session 位置字段，transcript、工具输入/输出中的绝对路径引用不做任何结构化迁移**。具体到本轮：`write` 工具状态仍是 `state.input.path=/private/tmp/evoremote-p0/gap1/src-a/continuity-probe.txt`，在目标端已失效（目标目录无该文件）。同机验证仍会掩盖"源绝对路径其实还能解析"这一点——跨主机失效已由第二轮缺口 4 证明。

## 缺口 1 判定

| 缺口 1 子项 | 判定 | 依据 |
|---|---|---|
| 非空真实 session（含模型调用与工具状态）可导出 | **成立** | 步骤 2；8 条消息、工具状态、reasoning 完整 |
| 可导入到不同目录/不同隔离 HOME | **成立** | 步骤 3；id 保留、消息逐字节相同 |
| 上下文连续性（模型能看到此前工具结果） | **成立** | 步骤 4；禁用工具的前提下答对文件名、路径与内容 |
| 持久性（导入进程结束后新实例可见） | **成立** | 步骤 6；CLI list / CLI export / HTTP API / DB 四路验证（首轮"退出码 0 但列表为空"的问题未复现） |
| 路径引用被安全结构化处理 | **不成立** | 见上表；仅位置字段改写，transcript 与工具状态中的源绝对路径原样保留 |
| 工作区/工具状态连续性 | **不成立** | 步骤 5；源端创建的文件不在目标目录，`MISSING` |
| 跨主机（Linux 容器）非空模型 session 续接 | **未验证** | 本轮未执行；第二轮缺口 4 只覆盖 shell-only session |

因此：**缺口 1 从"阻塞"推进为"部分关闭"**——其核心问题（真实非空 session 的导出、导入、上下文连续性与持久性）已获得正面实测证据；路径迁移、工具状态携带与跨主机续接仍缺失。

## 对实现的影响

1. `resume_session` 仍保持 **false**，跨主机迁移仍不启用：路径引用与工作区状态未解决前，端到端交接不成立。
2. 已可依赖的能力（可写入适配器设计）：session/message id 稳定、导入内容逐字节保真、导入结果在新进程与 HTTP API 中持久可读。
3. 适配器仍必须自行实现：transcript 与工具状态中路径引用的结构化转换；导入前 id 冲突检查、`subpath` 路径穿越校验；工作区文件（工具产物）的显式携带与重建策略。
4. 状态包策略不变：不得包含 `opencode.db*`、shell 输出、日志；秘密以引用传递。

## 事故、缺陷与未验证项披露

1. **脚本缺陷（已修）**：首次运行因 macOS bash 3.2 + `set -u` 下空数组展开报错（`extra[@]: unbound variable`），在发出任何模型请求前失败（`steps=0`）；计数器当时误加 1，修正为"无 step 不计费"后重跑。
2. **脚本缺陷（已修）**：首次成功运行的 HTTP 持久性检查使用了 `lib.sh` 的 `oc_serve`，它会创建**自己的**隔离 HOME（`gap1dst`），因此读到的是另一个数据库，得到 `SessionNotFoundError`——该结果是脚本错误，不是产品结论。主脚本已改为在目标 HOME 上起服务，并由 `gap1b-api-persistence.sh`（无模型调用）重新取证。
3. **预算计数口径**：计数器对每次 run 额外计 1 次（自动生成 session 标题的请求在事件流中不可见），因此 12 是保守上界；可观测 `step_finish` 为 8 次（1 次探针 + 7 次脚本内）。未超 50。
4. **未验证项**：跨主机/容器中的非空模型 session 续接；未投递 inbox 在模型 session 中的处理；导入时目标端已有同 id session 的冲突行为；`--sanitize` 导出对模型 session 的影响（本轮未重复，第二轮已证明其不可用于迁移）；`session_part=6` 与 15 条消息的存储关系未进一步分析。
5. **同机局限**：源绝对路径在本机仍可解析，跨主机失效需引用第二轮缺口 4 的结论。
