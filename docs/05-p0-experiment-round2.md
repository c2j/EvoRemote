# P0 Agent 可携带性实验记录（第二轮）

- 日期：2026-12-18。
- 分支：`c2j/p0-experiment`（未推送）；脚本 `experiments/p0/`，产物 `experiments/p0/results/`。
- 候选：OpenCode `v2.5.1`。主机为 macOS arm64（`/Users/c2j/.opencode/bin/opencode`），Linux 目标使用 npm 包 `@opencode/cli-linux-arm64@2.5.1`。
- 前置：`docs/04-p0-portability-experiment.md`（首轮：P0 未通过，5 项阶段出口缺口）。
- 结论：**P0 仍未通过。** 本轮在不做任何模型调用的前提下，把缺口 2、3、4、5 从"未验证"推进到"有实测结论"；缺口 1 仍阻塞。所有结论只覆盖已执行的检查，不构成端到端交接完成的证据。

## 本轮范围

| 缺口 | 状态 | 说明 |
|---|---|---|
| 1 非空真实 session 的导出/导入/连续性 | **阻塞** | 需要真实模型请求；本轮未获 provider 与费用授权，未执行 |
| 2 跨目录路径结构化处理 | 已执行 | `experiments/p0/gap2-path-structure.sh` |
| 3 隐式依赖与秘密治理 | 已执行 | `gap3-dependency-inventory.sh` + `gap3b-session-env-restart.sh` |
| 4 固定 digest 的 Linux 容器导入与继续工作 | 已执行 | `gap4-linux-container.sh` + `gap4-container-inner.sh` |
| 5 源端写者停止与外部效果 | 已执行 | `gap5-writer-stop.sh` |

复现：`bash experiments/p0/run-all.sh`（缺口 3b 必须在 3 之后；缺口 4 需要可用的 Docker daemon，daemon 不可用时脚本写 `results/gap4/BLOCKED.md` 并以退出码 2 结束）。

## 实验约束与隔离

- 全部 OpenCode 调用使用隔离临时 HOME：`HOME` 与 `XDG_{DATA,CONFIG,CACHE,STATE}_HOME` 均指向 `$P0_ROOT/<name>/home`（默认 `P0_ROOT=/tmp/evoremote-p0`）。
- `lib.sh` 的 `oc_assert_isolated` 在每次调用前校验上述 5 个变量都位于 `$P0_ROOT` 下，否则拒绝执行（见文末"事故与风险披露"）。
- 全程无模型调用：只使用 `session.create`、`session.shell`、`session.synthetic`、`session export/import`、`session.move`。因此"非空 session"指的是含真实工具执行结果的 session，不是含模型推理的 session。
- 实验用端口：gap2 45711/45712，gap3 45721，gap3b 45722，gap4 45751，gap5 45731/45732/45733，外部效果监听 45798。
- 实验写入的密钥全部是显式伪造值（`sk-p0-FAKE-…`、`p0-fake-…`），不含任何真实凭据。

## 缺口 1：阻塞（未执行）

未执行原因：证明"非空真实 session 的上下文连续性"必须发起模型请求（`session/prompt` 或等价 API），本轮没有 provider 选择与费用授权。

解除阻塞所需授权与输入：

1. 指定 provider 与模型，以及可接受的费用上限；
2. 允许在隔离 HOME 中产生真实 transcript（含工具调用与文件写入）；
3. 明确"连续性"的判定标准（同一 session 续接后，模型是否能看到此前的工具结果与文件状态）。

在此之前，不得用握手、空 session 加载或本轮的 shell-only session 替代该证据。

## 缺口 2：跨目录路径处理（已执行）

方法：在源目录 `src-a` 用 4 次 `session.shell` 构造非空 session（含 `pwd`、读取绝对路径文件、读取前缀冲突目录 `src-a-2`、在命令与输出中同时提及两个目录），导出后通过 API 导入到另一隔离 HOME 的目标目录 `src-b`；另构造一份离线 session，字段中同时包含结构化工具状态（`state.input.filePath`、`state.metadata.path`）与自由文本。证据：`results/gap2/`。

| 检查 | 结果 |
|---|---|
| 导入后 session id | 保留（`ses_d781f35a…` 源与目标一致） |
| 导入后 message id | 4 条全部保留 |
| `info.location.directory` | 改写为目标目录（唯一被改写的路径字段） |
| 消息体中的源目录字符串 | 源 7 处、目标导出中仍为 7 处；目标目录字符串 0 处 |
| 前缀冲突目录 `src-a-2` | 3 处未被改写、未被破坏（说明没有做全局文本替换） |
| 结构化工具状态路径（构造导入） | `state.input.filePath`、`state.metadata.path`、`state.content`、`state.metadata.preview`、命令与自由文本共 8 处源路径全部保留 |
| 目标中的新 shell | `pwd` 输出目标目录；源绝对路径在**同机**仍 `exit 0` |
| pending inbox | 源 session 有 5 条 synthetic inbox，导出中 0 条 |
| `session.move` | 追加一条 `location-switched` 消息（含 `previous.location.directory`、新 `location`、`subpath`），不回写历史消息 |
| 导入后的 `subpath` | 主机上为 `../../../../../tmp/evoremote-p0/gap2/src-b`，多级上跳，未被拒绝 |
| id 校验 | 构造导入中由调用方指定的 session id 与 message id 被原样接受；`projectID` 被替换为目标项目 |
| `--sanitize` 导出 | `title`/`directory`/`command`/`output`/`metadata` 全部替换为 `[redacted:…]`，结构保留、内容与路径被销毁 |

结论：

- provider 的导入**只做 session 位置的结构化改写**，不对 transcript、命令、输出或工具状态中的路径引用做任何转换。`docs/01` §5.3 要求的"适配器结构化转换路径"必须由 EvoRemote 自行实现，不能依赖 provider。
- 同机验证会掩盖问题：源绝对路径在同机仍可解析，只有跨主机才暴露（见缺口 4）。
- 导入不校验调用方提供的 id，也不拒绝 `../` 形式的 `subpath`；适配器必须自行做 id 冲突检查与路径校验。
- 未投递的 inbox 条目不进入导出，交接会静默丢失这部分输入。

## 缺口 3：隐式依赖清单与秘密治理（已执行）

方法：在隔离 HOME 中启动服务，写入伪造凭据（`POST /api/credential`）、尝试写入环境秘密（`PUT /api/experimental/secret`）、写入会话级环境变量（`PUT /api/session/{id}/environment`），执行会回显环境变量的 shell，然后导出原始与 sanitize 两份并扫描秘密；随后重启同一 HOME 上的 agent 复查持久化（gap3b）。证据：`results/gap3/`、`results/gap3b/`。

### 依赖清单（隔离 HOME 实测）

| 类别 | 位置 | 迁移含义 |
|---|---|---|
| 状态数据库 | `$XDG_DATA_HOME/opencode/opencode.db`（+ `-shm`/`-wal`，0600），75 条 migration | 会话、消息、inbox、凭据都在这里；不能随包迁移 |
| shell 输出文件 | `$XDG_DATA_HOME/opencode/shell/<projectID>/sh_*.out`（目录 0700，文件 0644） | 工具输出原文，可能含秘密 |
| 日志 | `$XDG_DATA_HOME/opencode/log/opencode.log`（0644） | 含路径、事件、命令 |
| 配置 | `$XDG_CONFIG_HOME/opencode`（config API 返回 `{path, type: directory}`；本次为空目录）、`service.json`（0600） | 目标端需重建 |
| 原生 helper | `$XDG_CACHE_HOME/opencode/bin/opencode-pty/0.6.0-<hash>/opencode-pty`（0700） | 不在 npm tarball 中；macOS 与 Linux 的 hash 不同 |
| PTY 状态 | `$XDG_STATE_HOME/opencode/pty/<uuid>/{service.json,service.lock}`、`$XDG_STATE_HOME/opencode/service.json` | 运行期状态，不可迁移 |
| 监听的路径 | `/`、`/etc`（容器）、`/private`、`/private/tmp`、`/Library/Application Support`；HOME 与项目下的 `AGENTS.md`/`CLAUDE.md`；`~/.claude/CLAUDE.md`；`~/.config/opencode/{AGENTS.md,CLAUDE.md,skill,skills}` | 目标端行为依赖这些文件是否存在 |
| 插件 / 技能 / MCP | 108 个 builtin 插件、3 个 builtin 技能、0 个 MCP（隔离环境） | 用户自定义项需单独清点 |
| 托管后台服务 | channel 固定端口（latest/dev/beta/next 49374，local 49375），macOS 走 launchd | **隔离 HOME 不能隔离它**，见风险披露 |
| 凭据存储 | DB `credential` 表 `value` 为明文 text；`GET /api/credential` 明文返回 | 见下节 |
| 会话级环境变量 | 注入工具子进程；未落在专用秘密表 | 重启即失（gap3b） |

### 秘密治理评估

| 观察 | 证据 | 迁移处理 |
|---|---|---|
| 凭据明文存于 DB，且 API 明文返回 | `results/gap3/credential-list.json`、`db-schemas.txt`、`db-secret-rows.txt` | handoff 包**必须排除** `opencode.db*`；目标端重新授权 |
| 伪造 API key 出现在 `opencode.db-wal` | `secret-locations.txt` | 同上 |
| 会话级环境变量对工具子进程可见 | `shell-secret-visibility.json`（`session_secret_visible=p0-fake-…`，`env_secret_visible=<unset>`） | 目标端必须重建；不能假设可迁移 |
| 会话级环境变量**不持久化** | `results/gap3b/analysis.txt`：重启后同一 session 的新 shell 输出 `after_restart=<unset>`，而凭据仍在且仍明文 | 交接后的 session 缺少这些变量，行为可能与源端不同 |
| 一旦秘密被工具输出回显，就进入 transcript 与导出 | `export-secret-scan.txt`：原始导出含会话秘密 1 处；`secret-locations.txt`：同一值出现在 `sh_*.out` | 导出本身是秘密载体，必须按秘密处理 |
| 全局环境秘密默认关闭 | `env-secret-list.json`：`ForbiddenError: Environment secrets are disabled; enable experimental.env_secrets.` | 目标端若开启，秘密面扩大 |
| `--sanitize` 会连同路径一起销毁 | `export-sanitized.json`：`title`/`directory`/`command`/`output` 全部 `[redacted:…]` | sanitize 导出**不能**作为迁移通道 |
| 秘密落盘权限 | shell 输出 0644、log 0644（DB 0600） | 同机其他用户可读输出与日志 |

结论：OpenCode 的"可携带"只覆盖会话记录本身；数据库、shell 输出、日志、凭据与会话环境变量都是恢复的隐式依赖，其中至少 DB 与 shell 输出含明文秘密。EvoRemote 的状态包不能包含这些文件，秘密只能以引用（secret ref）形式传递并在目标端重新注入。

## 缺口 4：Linux 容器导入与继续工作（已执行）

环境：Docker server 29.9.2；镜像固定为 `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`（linux/arm64）；agent 取自 npm tarball，sha512 完整性校验通过（131,421,417 字节），容器内二进制 sha256 `4b96d3cd2390ee0479eb9214510a3885b144f7d61f25cbfe913afa12bb58efd3`。证据：`results/gap4/`。

| 检查 | 结果 |
|---|---|
| 二进制可执行性 | ELF aarch64；`ldd` 只解析到 glibc 系列；`opencode v2.5.1`；以 uid 1000（`setpriv`）亦可运行 |
| 源目录是否存在于容器 | 不存在（真实跨主机场景） |
| CLI 导入 HTTP 导出体（`{"data": …}`） | 失败：`Failed to import session: Bad Request`（退出码 1） |
| CLI 导入解包后的导出体 | 成功：`Imported session: ses_…`（退出码 0），`session list` 可见 |
| CLI 导出的形状 | 裸 payload（无 `data` 信封）→ CLI export → CLI import 是可用往返，HTTP 导出必须先解包 |
| 导入后 id | session id 与 message id 全部保留 |
| 导入后位置 | `location.directory=/workspace`，`subpath=null`；transcript 中源目录字符串仍为 2 处 |
| 继续工作：`pwd` | `/workspace`（执行跟随导入后的位置） |
| 继续工作：`cat a.txt` | `alpha-content`（相对路径在目标工作区解析） |
| 继续工作：源 transcript 中的绝对路径 | `exit 1`，`cat: /tmp/evoremote-p0/gap4/src-a/a.txt: No such file or directory` |
| 网络 | phase1 `--network none`（探测：DNS/TCP 均失败）与 phase2 默认桥接（DNS/TCP 均成功）结果一致 |
| 原生 helper | 两个 phase 的缓存中都出现 `opencode-pty/0.6.0-7a0f3fa51d79d068/opencode-pty`（0700）；即 shell 工具不依赖网络（helper 来源未进一步验证） |
| 状态权限 | `opencode.db*` 0600，`service.json` 0600，shell 输出文件 0644，log 0644 |

结论：在固定 digest 的 Linux 容器中，"解包后的导出 → CLI 导入 → 在目标目录继续执行 shell"是可行的；但 transcript 中的源绝对路径在跨主机后直接失效，且不会被改写。这与缺口 2 的结论一致，并给出了跨主机的实测证据。该结果仍不构成"上下文连续性"证据（无模型请求）。

## 缺口 5：源端写者停止与外部效果（已执行）

方法：三个阶段。A 用 provider 自身的 `DELETE /api/shell/{id}` 停止写者；B 在写者仍在写时 SIGKILL agent；C 先让一条外部 HTTP POST 生效，再 SIGKILL agent。证据：`results/gap5/`。

| 阶段 | 观察 |
|---|---|
| A 优雅停止 | 子进程终止（pid 消失，文件行数停在 9）；registry 清空；消息 `status=killed`、`exit=null`；此后该消息的 output 变为 `Shell command output is no longer available.`；工作区文件保留 9 行 |
| B SIGKILL agent | 子进程同样终止（终止机制未验证）；持久化状态仍为 `status=running`、`exit=null`、`output=null`；重启后 registry 为空（无孤儿接管）；工作区 `orphan.txt` 停在 16 行 |
| 导出一致性 | 写者运行中导出与 kill 后导出内容相同，都**只含**更早那条 killed 消息；running 消息完全不进入导出 |
| C 外部效果 | 效果已发生（`effects.log` 1 行 `POST /effect body=effect=phaseC`）；kill 后存活状态仍为 `running`/`output=null`；导出不含该命令，也不含该 URL |
| 效果账本 | 导出结构中不存在 effect/ledger 类键（消息级键仅 `background, cache, command, completed, cost, created, cursor, directory, id, info, input, location, messages, metadata, output, projectID, read, reasoning, shellID, size, status, time, title, tokens, truncated, type, updated, write`） |
| 静默/挂起原语 | 暴露的 API 中没有 session 级 quiesce/suspend；仅有 `experimental.persistentPty.handoff`、`experimental.persistentPty.shutdown`、`experimental.automation/{id}/pause`、`experimental.session.wait`。DB `session_v2` 有 `time_suspended`/`resume_attempts` 列，但无对应接口 |
| registry 中的输出文件 | `file` 指向源 HOME 下的 `…/shell/<projectID>/sh_*.out`（源端绝对路径） |

结论：

- provider 没有可用的"停止源端写者并让状态可信"的原语：优雅停止后输出即不可读，SIGKILL 后状态仍声称 running。
- 未完成的 shell 消息被导出**静默丢弃**，交接双方对"发生过什么"会得出不同结论。
- 已发生的外部效果在存活状态与导出中都没有记录，无法核销。
- 因此"停止源端 + 导出 + 目标端继续"目前无法做到状态一致；这一项不能判定为通过。

## 对实现的影响

1. OpenCode profile 的 `resume_session` 保持 **false**；不启用跨主机迁移。
2. 适配器必须自行实现（provider 不提供）：
   - transcript、命令、输出与工具状态中路径引用的结构化转换；
   - 导入前的 id 冲突检查、`subpath`/路径穿越校验、payload 解包与 schema 校验；
   - 未投递 inbox 的显式处理（丢弃需记录）；
   - 外部效果账本与"停止写者"协议（在 provider 无原语的情况下，只能先停写者再导出，并接受状态不可信）。
3. 状态包不得包含 `opencode.db*`、shell 输出、日志；秘密以引用传递并在目标端重新授权；会话级环境变量需在目标端重建。
4. `--sanitize` 导出不可用于迁移。

## 事故与风险披露

1. **早期探针触及用户真实 XDG 目录（只读）。** 本轮早期有一次探针使用单行 `export HOME=… XDG_DATA_HOME=$HOME/…`（`$HOME` 在赋值前展开），导致 `opencode api --standalone GET /doc` 与 `GET /openapi.json` 两次只读请求落在用户真实 XDG 目录，并启动了两次短生命周期服务。已核对：用户日志窗口内只有 `--help`/`--version`/API 文档类条目，无 `evoremote-p0`/`gap2-source` 匹配；用户 DB 的 WAL/SHM 无相关字符串；实验 session 只存在于隔离 HOME。随后在 `lib.sh` 增加 `oc_assert_isolated` 守卫。
2. **CLI 导入会触发机器全局托管服务。** `opencode session import` 走 `service.ensure`，会在 channel 固定端口（latest 为 49374，macOS 走 launchd）启动服务，隔离 HOME 无法隔离它，可能与用户自己的 OpenCode 服务冲突或安装 launchd agent。因此 gap2 的 CLI 导入步骤改为 opt-in（`P0_RUN_CLI_IMPORT=1`），本轮未在主机执行；已确认未安装 launchd agent、用户日志无导入记录。缺口 4 的 CLI 导入在容器网络命名空间内执行，无此风险。
3. **Docker。** 主机使用 Docker Desktop；用户已有的 pgadmin4 容器未被触碰。131 MB 的 npm tarball 缓存于 `/tmp/evoremote-p0-cache`（不进仓库）。
4. **未验证项。** helper `opencode-pty` 的来源、gap5 中子进程随 agent 一起终止的机制、round 1 中"CLI 导入退出码 0 但 standalone 列表为空"的确切成因，本轮均未进一步验证。
