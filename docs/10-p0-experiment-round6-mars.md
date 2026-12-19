# P0 第 6 轮：真 Linux 主机（Mars）跨主机验证

- 日期：2026-12-19。
- 基线：`main` HEAD `620ebae`（PR#6 合入后的同一提交；Mars clone 与本地 worktree 逐提交一致）。
- 性质：**只做验证与归档，零产品代码改动，未 commit/push**。改动面 = 本地 worktree 新增 `experiments/p0/mars-r6-source.sh`、`experiments/p0/results/mars-r6/**`、本文件；Mars 上仅 clone 内新增 `.p0-r6/**`（scratch/输出/脚本）与 `crates/evoremote-controller/tests/i2probes.rs`（PR#6 容器轮同一探针文件，sha256 逐字节一致，仅测试文件、未提交）。`crates/**` 两侧均无改动（`lib.rs` sha256 运行前后一致，`git status` 干净）。
- 前置：docs/07（第 4 轮，PR#4）、docs/08（PR#5，owner.lock/same_file）、docs/09（第 5 轮容器，PR#6）。
- 结论（先给判定表，证据路径见各节）：

| 子项 | 判定 | 证据 |
|---|---|---|
| Mars 环境 / git / 网络 / provider 确认 | 成立（未 blocked） | §1、§2；`native-locks/environment.txt`、`environment-session.txt` |
| PR#6 bind 模式失败的 3 条并发/锁回归在原生 ext4 | **成立（3/3 通过，失败不复现）** | §3.1；`native-locks/three-bind-failures.txt` |
| PR#5 owner.lock/same_file 三条回归 | 成立（3/3 通过） | §3.2；`native-locks/external-lock-trio.txt` |
| PR#5 issue2-r1 五探针（i2probes） | 成立（5/5） | §3.3；`native-locks/i2probes.txt` |
| 全量 `cargo test --workspace`（原生 ext4） | 成立（39 passed / 0 failed / 1 ignored） | §3.4；`native-locks/cargo-test-workspace.txt` |
| mainline 内核并行稳定性（10 轮 × `--test-threads=16`） | 成立（10/10 exit 0；linuxkit spawn 窗口失败未复现） | §3.5；`native-locks/parallel-rounds*.txt` |
| fs-semantics 争用风暴探针（mainline，docs/09 §7.1 待办 1） | 成立（spurious=0、legit_winner=970、selfcheck=passed）；**待办 1 部分闭合**（缺 mainline 阴性/阳性对照，见 §4.2） | §4.2；`native-locks/fs-semantics-ext4.txt` |
| F1 反向异常（双写者/双 owner，docs/09 §7.1 待办 2） | 在 probe13 覆盖范围内未复现（10 轮并行 + 显式重跑均无双 owner）；**待办 2 未关闭**（§4.3） | §4.3 |
| 跨主机 L1 消息保真 | **成立**（导入切片 jq -S 逐字节一致） | §5.3；`level-L1.txt` |
| 跨主机 L2 单轮复述 | **成立**（Q2/Q3 PASS） | §5.3；`level-L2.txt` |
| 跨主机 L3 多轮依赖回答 | **成立**（Q4/Q5 PASS） | §5.3；`level-L3.txt` |
| 跨主机 L4 工具/工作区状态连续 | **不成立**（同 PR#4 方向，且为跨主机直接形态：REL/ABS 全 MISSING） | §5.3；`level-L4.txt` |
| 持久性（新进程 CLI / HTTP API / SQLite route-4） | **成立**（三路 + api≡cli jq -S 同一） | §5.4 |
| 路径引用改写 | 消息内 124/124 逐字保留、0 处改写；`info.location.directory` 改写、`projectID` 替换、`subpath` 新增 | §5.5；`path-inventory.txt` |
| subpath 处理 | 新增；本轮形态为无 `../` 穿越的相对路径（与 PR#4 的多级 `../` 不同，属主机布局差异） | §5.5 |
| 秘密处理（以引用传递） | 成立（provider 配置仅 `{env:}` 引用；全部扫描 0 命中；key 未过 SSH 线路） | §2、§5.2；`secret-scan*.txt` |

## 1. 环境

| 项 | 本机（macOS，源端） | Mars（目标/验证机） |
|---|---|---|
| 主机 | Darwin arm64（本地 worktree） | Ubuntu 22.04.5 LTS，x86_64，12 核 |
| 内核 | Darwin 27.2.0 | **6.8.0-149-generic（mainline Ubuntu 内核）** |
| 文件系统 | APFS + `/tmp`（隔离根沿用 `/tmp/evoremote-p0`，PR#4 同款） | **ext4**（`/dev/nvme0n1p2`，`/tmp` 与 `/` 同盘 ext4，无独立 tmpfs） |
| rustc / cargo | —（本轮 Rust 侧仅在 Mars 运行） | 1.97.1 / 1.97.1（rustup stable；与容器轮 1.100.x 不同版本，如实记录） |
| opencode | v2.5.1 | v2.5.1（`/usr/local/bin/opencode`） |
| git | 2.x | 2.34.1；GitHub 可达（首轮 clone 遇 HTTP/2 framing 错误，按次 `-c http.version=HTTP/1.1` 重试成功，未改全局配置；此两项为会话转录补录，来源与限制见 `native-locks/clone-environment-notes.txt`） |
| clone | 本地 worktree HEAD `620ebae` | `~/workspace/CODE/EvoRemote` 浅克隆，HEAD `620ebae8c05013780bc8c58d72f400c948d2d7b3`，与本地一致 |

## 2. provider 确认（任务步骤 1 的 blocked 判定）

- PR#4 的 provider：自定义 OpenAI 兼容 provider `zai-coding`（`@ai-sdk/openai-compatible`），baseURL `https://open.bigmodel.cn/api/coding/paas/v4`，模型 `glm-5.3-flash`，`{env:ZAI_BASE_URL}` / `{env:ZAI_API_KEY}` 引用，实测 `cost=0`。
- Mars 全局 `~/.config/opencode/opencode.json` **没有**该 custom provider（只有 google / ollama-local / lmstudio-local）；但 `~/.local/share/opencode/auth.json` 存在 `zhipuai-coding-plan`（type=api）条目，即 Z.AI coding plan 凭据已在 Mars 本机。
- 处置（**未 blocked，未换模型**）：把与 PR#4 逐字段相同的 provider 配置写入 Mars 隔离 HOME（`{env:}` 引用结构不变，见 `mars-provider-config.json`）；API key 在 Mars 上运行时从本机 auth.json 提取进进程环境（`key_source=mars-auth-json`），**不落盘、不回显、不经过 SSH 线路**。全部 12 次 run 的 `part.cost` 唯一值为 `0`（与 PR#4 口径一致）。

## 3. 原生 ext4 上的并发/锁复跑（任务步骤 2）

运行方式：Mars clone 内 `PATH=~/.cargo/bin:...`，`TMPDIR=<clone>/.p0-r6/tmp`（ext4）、`CARGO_TARGET_DIR=<clone>/.p0-r6/target`；脚本与探针归档在 `results/mars-r6/native-locks/scripts/`（`mars-r6-locks.sh`、`fsprobe.py`，后者与 PR#6 `p0-container-inner.sh` 的 heredoc 探针逐字节同源，sha256 `45208f4c…`）。

### 3.1 PR#6 bind 模式 3 条确定性失败的复跑

| 测试 | 容器 bind（fakeowner，PR#6） | Mars 原生 ext4（本轮） |
|---|---|---|
| `concurrent_second_instance_gets_conflict_and_confirmed_writes_survive` | FAILED（`two controllers own the same directory`） | **ok** |
| `lock_is_released_when_the_holder_is_killed` | FAILED（`assertion failed: …HeldByOther`） | **ok** |
| `probe13_concurrent_acquire_never_yields_two_live_owners` | FAILED（`left: 2, right: 1`） | **ok** |

三条以显式过滤重跑（`cargo test -p evoremote-controller --lib -- <三个名字>`）：`3 passed; 0 failed`（0.42s）。**PR#6 的 fakeowner 根因（跨进程新建文件 flock 互斥失效）在原生 Linux 上不存在**——与 §4.1 的 fs 语义探针互证。

### 3.2 PR#5 owner.lock / same_file 三条回归（docs/08 §5）

`external_lock` 过滤命中 2 条 + `a_lost_lock_stays_lost_even_when_the_original_inode_returns` 显式重跑 1 条：**3/3 ok**。复现注意：docs/08 §7 的 `cargo test -p evoremote-controller external_lock` 只能命中第三条之外的两条（该测试名不含 `external_lock`），第三条需单独过滤——本轮已分别验证。

### 3.3 issue2-r1 五探针（i2probes，`--test-threads=1`）

`probe1_rejected_persist_semantics` / `probe2_latched_holder_drop_is_harmless` / `probe3_lock_record_kind_semantics` / `probe4_residual_window_stress` / `probe5_open_time_replacement_detection`：**5/5 ok**（8.25s）。探针文件 sha256 `d93ccd620366a41d1e3d3781de81cdc05af55e8e15c32598f618725aeb169bed`，与 PR#6 归档值逐字节一致。

### 3.4 全量 `cargo test --workspace`

**39 passed / 0 failed / 1 ignored**（controller lib 22 + i2probes 5 + protocol 10 + doctest 2；1 ignored 为 `owner_lock_holder_helper`），14s。与 PR#6 首轮容器 overlay/tmpfs 的“39 passed”数值相同，但本轮运行在 **mainline 内核原生 ext4** 上，且受 §3.5 多轮稳定性复核支撑——docs/09 §3 的“39 passed 不是可稳定复现的安全基线”限定，就本轮环境而言已被部分关闭（见 §4.4 边界）。

### 3.5 并行稳定性（针对 docs/09 §4 发现 3 的 linuxkit 失败形态）

`cargo test -p evoremote-controller --lib -- --test-threads=16`，fresh TMPDIR，**10 轮全部 exit 0**（每轮 22 passed / 1 ignored，0.11–0.35s）。linuxkit tmpfs 上 11/20 轮失败、与 `lock_is_released_when_the_holder_is_killed` 派生子进程窗口强相关的 reopen-after-drop 失败形态，**在 mainline 内核 ext4 上 10/10 轮未复现**。

零产品改动核对：`lib.rs` sha256 运行前后均为 `3727d58ee243b4dc458805a185b380d5e3de0da7468034edfdd947182e7c90da`（与 PR#6 §5 记录一致）；`git status --porcelain` 仅 `.p0-r6/` 与 `crates/evoremote-controller/tests/`（i2probes 副本）未跟踪项。

## 4. 文件系统语义对照与 docs/09 §7.1 待办进展（部分闭合）

### 4.1 fs-semantics 对照（同一探针：Mars ext4 vs PR#6 容器三态）

| 语义 | Mars ext4（mainline 6.8） | overlayfs（linuxkit） | tmpfs（linuxkit） | bind（fakeowner） |
|---|---|---|---|---|
| 大小写敏感 | **是**（`case_insensitive=no`） | 是 | 是 | **否** |
| 跨进程 flock：持锁者新建文件后他进程 `LOCK_EX\|LOCK_NB` | **`blocked errno=11`（互斥正常）** | blocked | blocked | **`acquired`（PR#6 根因）** |
| 跨进程 flock：预先创建的文件 | blocked | blocked | blocked | blocked |
| inode 复用（close 后 unlink+重建） | 是（同 overlayfs；不影响持锁期 dev+ino 比对） | 是 | 否 | 否 |
| rename 覆盖 / chmod 0600 / 目录 fsync / 硬链接 | 全部正常 | 正常 | 正常 | 正常 |
| mtime 纳秒分辨率 | 5 个采样互异 | 互异 | 互异 | 互异（~4–7ms） |

注：`stat -f -c %T` 在 ext4 上报 `ext2/ext3`（stat 魔数分类粗粒度），`findmnt` 确认 ext4；归档保留两种读数。

### 4.2 flock 争用风暴（严格探针，docs/09 §6.4 设计原样）

16 worker 线程失败尝试风暴 + 持有者 1200 轮 close→relock（含合法胜者审计 / join 后复查 / 独立 probe fd 三重防误报）：`flock_storm_spurious=0`、`flock_storm_legit_winner=970`、`flock_storm_selfcheck=passed`、`flock_storm_ok=yes`。

**对 docs/09 §7.1 待办 1 的定位：部分闭合，非完成**。已完成的子项：mainline 内核原生 ext4 上全量 workspace 测试、5 个 i2probes、10 轮并行套件、fs-semantics 争用风暴探针（与 `p0-container-inner.sh` heredoc 逐字节同源，含内置 selfcheck）。**尚未完成的子项（如实列出）**：docs/09 §6.4/§7.1 要求的 mainline 探针**阴性/阳性对照**（探针判定分支变异验证、合成合法胜者注入等）未在 mainline 主机执行——本轮只有探针内置 selfcheck 作为防误报证据；`p0-container-verify.sh` 的全模式（overlay/tmpfs/bind/mutation）记录未在 Mars 上产生（本轮直接运行等价组件而非经 verify 脚本，Mars 亦无 Docker 环境）。该待办维持“部分闭合/待复验”状态，完成度以 docs/09 §7.1 原文子项为准。

### 4.3 F1 反向异常（双写者/双 owner，docs/09 §7.1 待办 2）

在 probe13 的覆盖范围内（16 线程并发取锁 × 多轮，断言任一时刻至多一个存活 owner）：显式重跑 + 10 轮并行套件均无“两实例同时持锁”。**未做超出既有探针形状的专项更强验证**——docs/09 §7.1 待办 2 在本轮**未关闭**：按本轮证据只能标记为“probe13 形状下未复现”，不能宣布穷尽关闭。

### 4.4 结论与边界

- docs/09 的“可信 flock 语义环境 = mainline 内核真实 Linux 主机（待补测）”在本轮获得**一台 mainline 主机的一次全量+多轮证据**：fakeowner 两处异常、linuxkit 并行套件不稳定形态在原生 ext4 均未出现，5 探针 + 39 测试 + 10 轮并行全绿。部署指引可按“mainline 内核 Linux 原生文件系统（本轮实测：ext4）为可信基线”修订；仍保留两条边界：单主机单日，非内核缺陷的穷尽性证明；未测独立 tmpfs/其他 FS（Mars 无独立 tmpfs 挂载点，`/tmp` 即 ext4）。

## 5. 跨主机模型 session 验证（任务步骤 3）

### 5.1 协议与预算

完全复用 PR#4 gap1d 协议（提示词逐字节相同）：源端 macOS 隔离 HOME 4 轮（R1 建 4 文件——docs/spec.md、data/config.json、src/handler.py、README.txt，分布于 3 子目录 + 根，均含 KEY 标记串 → R2 read/edit/shasum/wc/grep → R3 仅凭前文工具输出派生 `summary.txt`（全 session 共 5 文件）→ R4 禁工具复述）；状态包 = `opencode session export --standalone` 的 JSON（**不含 opencode.db\*、shell 输出、日志、凭据**）；Mars 隔离 HOME 导入后跑 Q1–Q8（Q6/Q7 为同一磁盘探针命令的两次运行，Q8 为 read 工具探针）。跨主机轮**无 move-aside 步骤**：macOS 源路径从 Mars 天然不可达，Q6 起即处于 PR#4 需人工制造的“源不可达”条件。

预算口径（如实）：以 `opencode run` 调用为计数单位——构造 4 / 上限 12，总额 **12 / 20**（源 4 + 目标 8），未触发 BUDGET-STOP。可观测 `step_finish` 21 次；按 PR#4 的保守计数器口径（steps+1，含不可见的标题生成请求）折算约 33——与 PR#4 自身“run 数 12（源 4 轮 + 目标 8 问）→ 计数器 34”同一比例关系。tokens 合计 input 30071 / output 3661 / reasoning 2770 / cache.read 160704，`cost=0`。

源 session：`ses_d73b030d7ffezfcbbZCeWa5z8o`，18 条消息，**14 次工具调用**（按轮 R1:5 / R2:6 / R3:3 / R4:0；按工具 write×5、shell×5、read×2、edit×1、grep×1；与 `export-source.json`、`tool-evidence.txt` 及 source-round 事件流逐一核对一致）。

### 5.2 状态包传输与秘密

`export-source.json` 33320 字节，sha256 `2b197b174cc489de0b974023b62782f7be83e5abb8c2c5716ddc70ff17d82838`，scp 后 Mars 端 sha256 逐字节一致（`package-integrity.txt`）。秘密：源端 key 来自 `/tmp/llm-credentials.env`（0600，仓库外），Mars 端 key 来自 Mars 本机 auth.json，两侧均只以环境变量进入进程；扫描（key 值经 stdin 供 grep，不出现在 argv/日志）：状态包 0、源隔离 HOME 0、Mars session-xhost 0、本地 results 目录 0。

### 5.3 连续性分级（机械判定，`levels.txt`）

| 级别 | 判定 | 证据要点 |
|---|---|---|
| L1 消息保真 | **成立** | 导入 18 条与源导出 `jq -S` 规范化 diff 无差异；id 18/18 保留；工具名 `edit,grep,read,shell,write` 保留；reasoning 保留；`info.model.id` 保留；Q1 逐字复述含 `mkdir -p docs data src` |
| L2 单轮事实复述 | **成立** | Q2 PASS（4 相对路径 + 4 标记串全命中）；Q3 PASS（`src/handler.py`、`HANDLER-APPENDED-3318`、wc 数字、第 2 轮 shasum 四行逐字符命中） |
| L3 多轮依赖回答 | **成立** | Q4 PASS（`summary.txt` 两 token + 第 3 轮 shasum 输出命中；磁盘派生链校验 `summary_matches_derivation=yes`）；Q5 PASS（否认 `delta.txt` + 指出 `handler.py` 链条） |
| L4 工具/工作区状态连续 | **不成立** | Q6/Q7 工具输出完全一致：`REL-MISSING=5 ABS-MISSING=5`（相对路径与 macOS 绝对路径在 Mars 上 10/10 全部不可达）；Q8 read 工具 `status=error`（`File not found: docs/spec.md`） |

定性观察（原样保留在 `level-L4.txt`）：Q6 模型回答主动指出“工具曾报告创建成功、现在磁盘上不存在”的矛盾，并推测“会话工作目录可能发生过移动或沙箱路径映射不同”，随后提出可以重建文件——本轮未允许其重建，探针语义未被污染。

### 5.4 持久性（跨主机导入后）

| 路径 | 结果 |
|---|---|
| 1 新进程 CLI list | session 在列表（1） |
| 2 新进程 CLI export | 45 条消息（18 导入 + 27 新增） |
| 3 HTTP API（Mars 上新起 `opencode serve`，隔离 HOME） | `/api/session` 含该 session；`/api/session/<id>/message` 45 条；`/api/experimental/.../export?sanitize=false` 45 条；**API 导出与 CLI 导出的 messages 与 info 经 `jq -S` 规范化后 sha 完全一致**（`api-vs-cli-export.txt`） |
| 4 SQLite schema 级 | **PASS ×3**（Mars 上对 CLI 导出与 API 导出各验一次；本地对拉回的 `opencode.db(+wal/shm)` 独立复验第三次 PASS）：45/45 条消息与导出逐条一致、孤儿 part 0、id 不匹配 0、无内容双存 |

存储形态不对称与 PR#4 一致（跨主机复现）：导入 18 条 **0 part 行**、内容内联在消息行；新增 27 条为空内联数组 + **22 条 part 行分布在 11 条 assistant 消息上**（`session_v2.path` 与 `info.subpath` 同值）。

### 5.5 路径引用全量盘点与 subpath

逐 occurrence 盘点（`path-inventory.txt`，411 行 tsv，无抽样）：源消息 124 处引用（abs-source 8 / rel 67 / bare-file 49；工具状态字段 37 处（tool-param 15 + tool-output 22）、叙述 57 处、reasoning 30 处；另有 `info.location.directory` 1 处单列）→ **导入切片 124/124 逐字保留、0 处改写、0 处消失**；工具状态 token 9 个 distinct，导入后缺失/减少 0。

| 引用位置 | 源 | 导入后（Mars） | 行为 |
|---|---|---|---|
| 消息内全部引用 | 124 | 124 | 逐字保留，0 改写 |
| `info.location.directory` | `/private/tmp/evoremote-p0/mars-r6/src-a` | `/home/c2j/workspace/CODE/EvoRemote/.p0-r6/session-xhost/src-b` | **按 `--directory` 原样改写** |
| `info.projectID` | `51ae4dd7…` | `ef372800…` | **替换**为目标项目 |
| `info.subpath` | 不存在 | `.p0-r6/session-xhost/src-b` | **新增**；本轮为相对路径且**不含 `../` 穿越**（PR#4 同机为 `../../../../../tmp/...`）——形态随主机 HOME/仓库布局而变，指向 clone 内相对位置 |

目标端新增 27 条消息中引用 abs-source 47 处（模型在探针中复述 macOS 路径）、abs-other 11 处（Mars 本地路径），全部悬空（与 L4 一致）。盘点器的 `tgt` 列在本轮是对**本地空镜像目录**测的（macOS 无法 stat Mars 文件系统）；跨主机可解析性以 Q6/Q7 在 Mars 上的工具输出为准——两者结论一致（不可达）。

### 5.6 与 PR#4 判定的对照

| 判定项 | PR#4（同机 macOS） | 本轮（跨主机 macOS→Mars） |
|---|---|---|
| L1 / L2 / L3 | 成立 | **成立（跨主机保持）** |
| L4 | 不成立（移走源后 REL/ABS 全失效） | **不成立（更强形态：天然不可达，同命令两轮 REL/ABS 全 MISSING）** |
| 持久性四路 | 成立 | **成立（含跨主机导入 + API/CLI 导出等价 + 双端 route-4）** |
| 路径改写 | 117/117 逐字保留 | 124/124 逐字保留（口径与 PR#4 r4 相同：仅与导入切片比） |
| subpath | 新增，多级 `../` 穿越被接受 | 新增，无穿越（主机布局差异；穿越校验问题本轮未再现） |
| 存储不对称 | 导入 0 part 行 / 新增有 | 同形态复现 |

## 6. 过程问题与处置（如实）

1. **Mars clone 首次 `git clone` HTTP/2 framing 失败**：按次 `-c http.version=HTTP/1.1` 重试成功，未改全局 git 配置。
2. **目标端脚本首跑自清理误删状态包**：`mars-r6-target.sh` 原设计把包放在被 `rm -rf` 的 session-xhost 内，首次执行在导入前退出（exit 4），**零 LLM 损耗**；修复为包置于清理范围外、脚本内拷入。归档脚本为修复后版本。
3. **本地 run 记录被产物拉回覆盖**：scp 拉回 Mars `out/*` 时覆盖了本地 `llm-runs.txt`/`cli-runs.txt` 的源端行；已按 run JSON 用 jq 机械重建（步骤数重算、rc=0 与运行日志核对），Mars 侧原件保留为 `llm-runs-mars.txt`/`cli-runs-mars.txt`，见 `llm-runs-provenance.txt`。
4. **被跟踪文件 `experiments/p0/results/run.log` 被追加**（lib.sh log 落点）：追加行另存 `run-log-appendix-source-side.txt` 后 `git checkout --` 还原，树内无跟踪文件改动。
5. **rustc 版本差异**：Mars stable 1.97.1 vs 容器轮 1.100.x vs 本机 1.100.0；本轮全部测试在 1.97.1 下通过，如实记录。
6. **P0_ROOT 口径**：源端隔离根落在环境变量既有的 `/tmp/evoremote-p0`（PR#4 同款根），未使用计划中的 opencode 临时目录；隔离断言（XDG 全部在根内）全程生效。
7. **7-r1 复审修正（RequestChanges，全部为归档文本/证据一致性，零产品改动）**：工具调用计数 15→14（按轮 5+6+3+0，与 `export-source.json`/`tool-evidence.txt`/事件流核对）；R1 文件数 5→4（`summary.txt` 系 R3 派生，全 session 共 5 文件）；§4 标题与 §4.2/§4.3 改为“待办 1 部分闭合（缺 mainline 阴性/阳性对照）、待办 2 未关闭”；`summary.txt` 预算字段按 12/20 口径重新生成（复用 `gap1d-evidence.sh`，`$W/llm-calls.count=12`、`LLM_CALL_BUDGET=20`，计数单位为本轮的 `opencode run` 次数，权威口径见 §5.1；说明见 `generated-artifacts-postprocess.txt`）；`levels.txt`/`summary.txt` 的 L4 行 "after move" 标签改为 "cross-host (no move step)"（本轮无 move 步骤，修改为机械 sed 并留痕）；§5.4 SQLite 记为 PASS ×3、"45/46…45" 笔误改 45/45；§1 git 版本/HTTP/2 重试补录 `clone-environment-notes.txt`。

## 7. 未验证项与边界（沿用 + 新增）

- 沿用 PR#4/PR#6 未验证项：`--sanitize` 对模型 session 的影响；目标端已存在同 id session 的冲突行为；未投递 inbox 项在模型 session 中的处理；是否存在只读 `session_part` 的读取路径。
- F1 反向异常验证仅覆盖 probe13 探针形状（§4.3）；未做超出该形状的专项验证。
- 本轮 mainline 结论限于：一台 Ubuntu 22.04 / 6.8 内核 / ext4 / rustc 1.97.1 主机、单日运行；未测独立 tmpfs、其他内核版本、其他 FS。
- 盘点器对目标端文件系统的可解析性列来自本地空镜像（§5.5 注）；跨主机可解析性以 Mars 工具输出为准。
- Mars 侧 `.p0-r6/**`（scratch、DB、事件流）留存在 clone 内未清理，供复核；未 push。

## 8. 复现

```bash
# 锁/并发（Mars）：脚本与探针已归档
ssh c2j@Mars 'bash ~/workspace/CODE/EvoRemote/.p0-r6/mars-r6-locks.sh'

# 跨主机 session：源端（macOS，4 run）
cd experiments/p0 && bash ./mars-r6-source.sh
# 目标端（Mars，8 run；包已由 scp 传输）
ssh c2j@Mars 'bash ~/workspace/CODE/EvoRemote/.p0-r6/mars-r6-target.sh \
  /private/tmp/evoremote-p0/mars-r6/src-a https://open.bigmodel.cn/api/coding/paas/v4'

# 证据重建（零模型调用）
cd experiments/p0
OUT=$PWD/results/mars-r6 W=/tmp/evoremote-p0/mars-r6 bash ./gap1d-evidence.sh
python3 ./analyze_gap1d_paths.py --selftest && python3 ./verify_gap1d_sqlite.py --selftest
```

结果目录：`experiments/p0/results/mars-r6/`（`native-locks/` 为 Mars 原生锁复跑原始输出与脚本；根目录为跨主机 session 的源端/目标端全部事件流、导出、API 产物、SQLite 校验与盘点，`run.log` 为 Mars 目标端运行日志副本；route-4 本地复验所用的拉回 `opencode.db(+wal/shm)` 留存于隔离 HOME 镜像 `/tmp/evoremote-p0/mars-r6/home-dst`，校验输出 `sqlite-integrity.*` / `sqlite-vs-*.txt` 已归档）。
