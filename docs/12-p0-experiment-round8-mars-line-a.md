# P0 第 8 轮（A 线）：Mars 主线验证 pass——EvoRemote P0 回归 + EvoBuddy #78 secrets 平台语义对照

- 日期：2026-12-20。
- 基线：EvoRemote `main` HEAD `3f9fd3c`（PR#1–#8 全部合入；本文件与 `experiments/p0/results/mars-r8/**` 随本轮 docs 归档 commit 落仓，head 以该 commit 为准）；EvoBuddy `main` HEAD `9d13262`（PR#109 = #78 secrets 合入，含 r1 修复 `2022e9b`）。
- 性质：**只做验证与归档，零产品代码改动**。EvoRemote 仅新增本文、`experiments/p0/results/mars-r8/**`；EvoBuddy 全程只读（未新增文件、未 commit）。运行期 scratch（`.p0-r8/**`、`crates/evoremote-controller/tests/i2probes.rs` 探针副本）均在提交前移除，`git status` 干净，未 push。
- 前置：docs/09（第 5 轮容器，PR#6，§7.1 显式待办）、docs/10（第 6 轮 Mars 原生锁复跑）、docs/11（第 7 轮导入安全）。
- 本轮定位：docs/09 §7.1 两条待办的**进一步闭合** + #78 secrets 的 **Linux 实机语义对照**（"Mars 主线验证 pass"A 线）：
  1. 全量 `cargo test --workspace` + i2 探针（PR#5 issue2-r1 五探针）+ PR#6 fs-semantics 含争用风暴检查，在 Mars 原生 Linux（mainline 6.8 内核、ext4）复跑；
  2. overlayfs/tmpfs/bind 三模式对照在 Mars 上经 Docker 完成（本轮新具备 Docker 29.10.2；round-6 时该机无 Docker，环境已变化，如实记录）——容器共享 **mainline 内核**，正是 docs/09 要求的"真实 Linux 主机全模式复跑"环境，另加 mutation 模式做 mainline 上的产品级阳性对照；
  3. EvoBuddy #78 secrets：17 条 secrets 单元探针在 Mars 实跑 + **真实 Secret Service（gnome-keyring 40.0）实机探针**——keyring 可用性、收发、跨命名空间物理隔离与清理。

## 0. 判定表

| 子项 | 判定 | 证据 |
|---|---|---|
| 全量 `cargo test --workspace`（Mars 原生 ext4，含 5 个 i2 探针） | **成立（71 passed / 0 failed / 1 ignored，exit 0）** | §2.1；`native-ext4/cargo-test-workspace.txt` |
| PR#6 bind 模式 3 条确定性失败在原生 ext4 | 成立（3/3） | §2.2；`native-ext4/three-bind-failures.txt` |
| PR#5 external_lock/same_file 三条回归 | 成立（3/3） | §2.3；`native-ext4/external-lock-trio.txt` |
| i2 五探针单线程单独运行 | 成立（5/5，12.55s） | §2.4；`native-ext4/i2probes.txt` |
| 并行稳定性 10 轮 × `--test-threads=16`（linuxkit 失败形态） | 成立（10/10 exit 0） | §2.5；`native-ext4/parallel-rounds-*.txt` |
| fs-semantics 争用风暴（原生 ext4，PR#6 r2 探针逐字节同源） | 成立（`spurious=0`、`legit_winner=944`、`selfcheck=passed`、`flock_storm_ok=yes`） | §3.1；`native-ext4/fs-semantics-ext4.txt` |
| 风暴探针阳性对照（判定分支变异 → 探针变红，mainline 主机） | 成立（`selfcheck=FAILED`、`flock_storm_ok=no`） | §3.2；`native-ext4/storm-probe-positive-control.txt` |
| Docker 全模式 overlay/tmpfs/bind/mutation（mainline 内核，docs/09 §7.1 待办 1 的全模式子项） | **成立（overlay/tmpfs/bind 均 71/0/1 全绿 + 风暴零假性；bind 的 fakeowner 两处异常均不复现；mutation 阳性对照成立）** | §4；`container-mainline/` |
| EvoBuddy #78 secrets 单元探针（Mars 原生） | **成立（17 passed / 0 failed）** | §5.2；`secrets-78/eb-secrets-tests.log` |
| #78 keyring 不可用注入 → fail-closed（无明文回退） | **成立** | §5.3；`secrets-78/eb-secrets-tests.log` |
| #78 审计行 0600 | **成立** | §5.4；`secrets-78/eb-secrets-tests.log` |
| #78 跨命名空间隔离（RPC 层） | **成立**（另附物理层观察，明确非同一保证） | §5.5；`secrets-78/eb-secrets-tests.log`、`live-probe-output.txt` |
| Linux 真 Secret Service 实机探针（gnome-keyring 40.0） | **成立**（store 组装/收发/跨 ns/清理全链路） | §5.6；`secrets-78/live-probe-output.txt` |
| 零产品改动核对 | 成立（lib.rs sha256 前后一致；EvoBuddy 无文件改动） | §2.6、§5.7 |

## 1. 环境

| 项 | Mars（本轮全部测试在此运行） |
|---|---|
| 主机 / 内核 | Ubuntu 22.04.5 LTS x86_64，12 核 / 15GiB；**6.8.0-149-generic（mainline Ubuntu 内核）** |
| 磁盘 | 双 ext4：`/`（`/dev/nvme0n1p2`，含 `/tmp` 与 Docker hostbind 源目录）与 `/home/oc`（`/dev/sda2`，仓库所在；本轮新记录——round-6 只记录了 `/` 一块） |
| rustc / cargo（宿主） | 1.97.1 / 1.97.1（rustup stable；与 round-6 相同，与容器轮 1.100.x 不同，如实记录） |
| git / python3 | 2.34.1 / 3.10.12 |
| Docker | **29.10.2（本轮新具备）**；storage driver `overlay2` |
| 容器镜像 | `evoremote-rust:bookworm`（Debian 12 bookworm，amd64，rustc/cargo 1.100.1，image sha `ebce98b2…`；容器内 `uname` 确认共享宿主 mainline 6.8 内核，**非 linuxkit**） |
| Secret Service | gnome-keyring-daemon 40.0，session bus `unix:path=/run/user/1001/bus`，`org.freedesktop.secrets` 由 gnome-keyring-daemon（pid 6219，session-8.scope）持有（`secrets-78/secret-service-environment.txt`） |
| EvoRemote / EvoBuddy | `3f9fd3c`（origin/main，含 PR#1–#8）/ `9d13262`（origin/main，PR#109） |

## 2. EvoRemote P0 回归（Mars 原生 ext4）

运行方式：EvoRemote clone 内 `TMPDIR=<clone>/.p0-r8/tmp`（ext4）、`CARGO_TARGET_DIR=<clone>/.p0-r8/target`；i2 探针以 `experiments/p0/container/i2probes.rs` 副本放进 `crates/evoremote-controller/tests/`（sha256 `d93ccd62…` 与 PR#6 归档逐字节一致，仅测试文件、未提交，提交前移除）。脚本归档于 `native-ext4/scripts/`（`mars-r8-native.sh`）。

### 2.1 全量 `cargo test --workspace`

**71 passed / 0 failed / 1 ignored，exit 0，25s**：

| 套件 | 结果 |
|---|---|
| controller lib（unittests src/lib.rs） | 54 passed / 0 failed / 1 ignored（1 ignored = `owner_lock_holder_helper`） |
| controller 集成测试 `tests/i2probes.rs` | 5 passed / 0 failed |
| protocol lib | 10 passed / 0 failed |
| controller doctest | 2 passed / 0 failed |
| protocol doctest | 0 passed / 0 failed |

与 round-7 记录的 Mars 数值（54/0/1 lib + workspace exit 0）一致；与 round-6 的 39 相比，增量来自 PR#7/PR#8 对 controller 的测试扩充（54 = 22 + 32）。

### 2.2 PR#6 bind 模式 3 条确定性失败（原生 ext4 显式重跑）

`concurrent_second_instance_gets_conflict_and_confirmed_writes_survive` / `lock_is_released_when_the_holder_is_killed` / `probe13_concurrent_acquire_never_yields_two_live_owners`：**3 passed / 0 failed（0.63s）**。PR#6 的 fakeowner 根因在 mainline 原生 ext4 继续不复现（round-6 同结论，本轮在含 PR#7/PR#8 代码的 head 复验）。

### 2.3 PR#5 external_lock / same_file 三条回归

`external_lock` 过滤 2 条 + `a_lost_lock_stays_lost_even_when_the_original_inode_returns` 显式 1 条：**3/3 ok**（docs/10 §3.2 的"第三条测试名不含 external_lock 需单独过滤"注意事项本轮再次适用并按此执行）。

### 2.4 i2 五探针单独运行（`--test-threads=1`）

probe1_rejected_persist_semantics / probe2_latched_holder_drop_is_harmless / probe3_lock_record_kind_semantics / probe4_residual_window_stress / probe5_open_time_replacement_detection：**5/5 ok（12.55s）**。

### 2.5 并行稳定性（docs/09 §4 发现 3 的 linuxkit 失败形态）

`cargo test -p evoremote-controller --lib -- --test-threads=16`，fresh TMPDIR，**10/10 轮 exit 0**（每轮 54 passed / 1 ignored）。linuxkit tmpfs 上与派生子进程窗口强相关的 reopen-after-drop 失败形态在 mainline ext4 继续未复现（round-6 同结论）。已知瑕疵：汇总文件 `parallel-rounds-summary.txt` 内有一行 grep 对自身 glob 的 stderr（内容完整，10 个 exit 码 + 10 行 test result 均在），见 §7.2。

### 2.6 零产品改动核对

`lib.rs` sha256 运行前后均为 `ac390f4e…`（本轮 head 的值；PR#7 已改 lib.rs，故不同于 round-6 记录的 `3727d58e…`，属预期）。`git status --porcelain` 仅 `.p0-r8/`、`tests/i2probes.rs` 副本与 results 未跟踪项（`native-ext4/zero-change-check.txt`）。

## 3. fs-semantics 与争用风暴（原生 ext4）

### 3.1 语义探针 + 争用风暴（PR#6 r2 探针逐字节同源）

探针 = `experiments/p0/results/mars-r6/native-locks/scripts/fsprobe.py` 副本（sha256 `45208f4c…`，与 PR#6 `p0-container-inner.sh` heredoc 逐字节同源）。结果（`fs-semantics-ext4.txt`）：

| 语义 | Mars ext4（mainline 6.8） |
|---|---|
| fstype（stat -f 粗粒度 / findmnt） | `ext2/ext3` / `ext4`（两种读数均归档，round-6 同现象） |
| 大小写敏感 | 是 |
| inode 复用：fd 打开期间 / close 后 unlink+重建 | 否 / 是（不影响持锁期 dev+ino 比对） |
| 同进程双重 open + flock 互斥 | 是（`flock_second_errno=11`） |
| 跨进程 flock：持锁者新建 / 预创建 | `blocked:11` / `blocked:11`（互斥正常） |
| rename 覆盖 / chmod 0600 / 目录 fsync / 硬链接 | 全部正常 |
| **flock 争用风暴**（16 线程失败风暴 + 持有者 1200 轮 close→relock） | `holder_ok=256 holder_fail=944 legit_winner=944 spurious=0 probe_held=0 join_timeout=0 worker_fails=172238 worker_acq=17711 worker_err=0 reacquire_fail=7675 other=0`；**`selfcheck=passed`、`flock_storm_ok=yes`** |

与 round-6（`legit_winner=970`）同型：全部持有者失败均由合法胜者解释，零假性 EWOULDBLOCK。

### 3.2 风暴探针阳性对照（mainline 主机，闭合 docs/09 §4.2 缺口的一部分）

对探针 scratch 副本做判定分支变异（禁用 `storm_verdict` 的两个合法胜者返回分支，模拟"不计胜者的朴素探针"；变异副本 sha256 `e9a8a505…`）：**`flock_storm_selfcheck=FAILED`、`flock_storm_ok=no`**——探针内置 selfcheck 能捕获判定逻辑破坏，阳性对照在 mainline 主机成立（round-5 仅在 macOS APFS 上做过同类验证，`container-r5-r2/storm-probe-validation.txt`）。阴性侧由探针内置 selfcheck 合成用例覆盖（legit_immediate/legit_join/join_timeout/probe_held/spurious 五分支）。变异仅作用于 scratch 副本，探针源与产品代码零改动。**合成合法胜者的独立容器内注入运行未做**（selfcheck 合成用例 + §4 mutation 模式为主要阳性证据，如实列出）。

## 4. Docker 全模式对照（mainline 内核，docs/09 §7.1 待办 1 的全模式子项）

**与原 wrapper 的差异（如实）**：`experiments/p0/p0-container-verify.sh` 硬编码 `--platform linux/arm64`（Docker Desktop macOS）；本轮用 Mars 适配 wrapper `mars-r8-container-mainline.sh`（归档于 `container-mainline/scripts/`，见该目录 `PROVENANCE.txt`：运行时其自身 `rm -rf "$OUT"` 删除了预置副本，现为按 worker 会话记录逐字节还原并经归档输出交叉验证）：`--platform linux/amd64`、省略宿主 cargo 基线段（原生 ext4 全量已在 §2 归档）、OUT/W 目录改名；**容器侧 inner 脚本 `p0-container-inner.sh` 逐字节未改**（sha256 `ce6b5b90…`，记录于 `container-mainline/environment.txt`）。复现链自测（bash -n + run_mode 挂载/平台全参数在一次性目录上实测可行，脚本本体不重跑以免覆盖归档）见 `scripts/dry-check.txt`。

**基镜像拉取差异（如实）**：docker.io 从 Mars 不可达（`failed to authorize: DeadlineExceeded`，两次；buildkit 对 daocloud 镜像的 HEAD 亦 401），改经 `docker pull docker.m.daocloud.io/library/debian:bookworm-slim` 拉取后 `docker tag` 为 `debian:bookworm-slim`，再用**仓库原 Dockerfile**（sha256 `b96e3677…`）构建成功。digest 原始证据（复核修复轮补采：pull 输出 `Digest: sha256:8fc23199…` 且 `Status: Image is up to date`、两 ref 的 `RepoDigests` 均含该 digest）见 `container-mainline/docker-build-attempts/daocloud-pull-rerun.txt`；全部尝试日志归档于同目录。属环境/网络差异，不影响镜像内容语义（同一官方镜像，不同拉取路由）。

### 4.1 实测结果（rustc/cargo 1.100.1，mainline 6.8 内核）

| 模式（被测 FS） | `cargo test --workspace` | i2probes 单独（`--test-threads=1`） | flock 争用风暴（16 线程 × 1200 轮） |
|---|---|---|---|
| overlay（容器 overlayfs，`overlay2`） | **71 passed / 0 failed / 1 ignored，exit 0**（64s） | 5/5（**8.87s**，`i2probes.txt` standalone 计时；workspace 套件内同名套件计时 8.96s） | `spurious=0 legit_winner=961 selfcheck=passed ok=yes` |
| tmpfs（`--tmpfs /mnt/tmpfs`，2G） | **71 passed / 0 failed / 1 ignored，exit 0**（42s） | 5/5（1.07s） | `spurious=0 legit_winner=952 selfcheck=passed ok=yes` |
| bind（宿主 `/dev/nvme0n1p2` ext4 bind mount） | **71 passed / 0 failed / 1 ignored，exit 0**（72s） | 5/5（8.51s） | `spurious=0 legit_winner=966 selfcheck=passed ok=yes` |
| mutation（overlay scratch 变异验证） | 见 §4.2 | — | — |

三模式的 fs-semantics 全部为 mainline 正常形态：`case_insensitive=no`、跨进程 flock（持锁者新建/预创建）均 `blocked:11`、per-inode 加锁正常。

### 4.2 变异验证（mainline 容器内，产品级阳性对照）

| 阶段 | 定向回归 3 条 | probe1 | probe5 | 恢复后 |
|---|---|---|---|---|
| baseline | 3 passed | pass | pass | — |
| 变异 A：`still_owns_path()` 恒 true（去掉 persist 前 recheck） | **0 passed / 3 failed（exit 101）** | **FAILED（101）** | **FAILED（101）** | sha 回到原值 `ac390f4e…`，3 passed |
| 变异 B：保留检测、仅移除 `needs_review` 闩锁 | **0 passed / 3 failed（exit 101）** | **FAILED（101）** | （未在变异 B 重跑，round-5 同口径） | sha 回到原值，3 passed |

（`container-mainline/mutation/summary.txt`、`mutation/*.txt`；sha256 链：`mutationA_lib_sha256=619bbb5b…`、`mutationB_lib_sha256=b6332848…`，两次恢复后均回到 `ac390f4e…`。）

### 4.3 与 PR#6 linuxkit 对照

| 语义 | PR#6 linuxkit bind（fakeowner） | 本轮 mainline bind（真实 ext4 bind） |
|---|---|---|
| 大小写不敏感 | **是** | **否** |
| 跨进程 flock：持锁者新建文件后他进程加锁 | **`acquired`（互斥失效，PR#6 根因）** | **`blocked:11`（互斥正常）** |
| 3 条并发/锁测试 | 3 FAILED | **3 ok**（含在 71 全绿内） |
| linuxkit 并行套件不稳定（reopen-after-drop） | tmpfs 上 11/20 轮失败 | **0/4 模式出现**（本模式 + 原生 10 轮均全绿） |

overlayfs/tmpfs 在 mainline 内核上同样全绿且风暴零假性——docs/09 §7.1 待办 1 的子项（mainline 全模式 + 新探针 + 阴性/阳性对照）在本轮完成：全模式 ✓、争用风暴探针 ✓（4 处运行 spurious 全 0）、阴性=selfcheck 内置 ✓、阳性=判定分支变异（§3.2，原生）+ 产品变异（§4.2，容器）✓。**docs/09 §7.1 待办 2（F1 反向异常专项）未关闭**（probe13 形状覆盖，沿用 docs/10 §4.3 边界）。

## 5. EvoBuddy #78 secrets 平台语义对照（Mars）

证据落仓说明（任务允许 EvoBuddy 侧 PR 或 EvoRemote docs，以实际落仓为准）：**本轮全部 secrets 证据落在 EvoRemote `experiments/p0/results/mars-r8/secrets-78/` 与本文**；EvoBuddy 仓库零改动（只读）。理由：#78 已随 PR#109 落地并自带单元探针，本轮是**平台语义复验**，不产生需要进 EvoBuddy 的新产品证据；新探针（scratch 实机探针）源码随本轮归档在 EvoRemote 侧。

### 5.1 对象与口径

- 被测：EvoBuddy `crates/eb-api/src/secrets.rs`（sha256 `6ae40a10…`，head `9d13262`），pinned crates `keyring-core 1.1.0` + `zbus-secret-service-keyring-store 1.0.1`（crypto-rust）。
- 命令：`cargo test -p eb-api --lib secrets::`（TMPDIR=/tmp，ext4；212 个其他 eb-api 测试被过滤）。
- 设计口径：`docs/design/secrets-custody-design.md`（sha256 `adf7db2c…`）——§1.2 命名空间推导/折叠、§2.1 unavailable≠not_found、§2.2 错误码表、§4 审计（metadata-only JSONL、0600、format_version）。

### 5.2 单元探针全集：17 passed / 0 failed（exit 0，0.02s）

`eb-secrets-tests.log`。与任务三项验收的对应见 §5.3–§5.5。

### 5.3 keyring 不可用注入 → fail-closed 报错（无明文回退）

- `unavailable_backend_leaves_no_plaintext_anywhere`：`DeadBackend`（恒拒）注入 → put 失败为 `SecretsError::Unavailable`，且临时目录除审计日志外**无任何明文残留**（r1 起探针还会扫描临时目录顶层，关闭"写明文+如实报错"的变异形态）。
- `unavailable_and_not_found_are_distinct`：死后端 → `Unavailable`；活后端缺条目 → `NotFound`。两码不合并（设计 §2.1）。
- `locked_backend_maps_no_storage_access_end_to_end`：keyring-core mock 注入一次性 `NoStorageAccess`（OS 对应 = 锁定的 keychain/集合）→ `SecretsError::Locked`，审计 `result=locked`；另直接断言完整映射表（`PlatformFailure→Unavailable`、`TooLong→TooLarge`、`BadEncoding→Backend`、`NoEntry→NotFound`）。任何形态下**无明文回退**（owner ruling ee20f40 §9.1）。

### 5.4 审计行 0600

- `audit_log_has_0600_permissions`：产品路径创建的审计文件 mode `0600`（r1 修复后经 `OpenOptionsExt::mode` 在创建时即 0600，无 chmod 竞态窗口）。
- 配套：`audit_is_metadata_only_and_symmetric`（仅元数据、put/get 对称）、`audit_sequence_survives_reopen`（序列号跨重开恢复）、`audit_write_failure_fails_the_operation`（审计失败则操作失败，fail-closed）、`clear_namespace_is_host_only_and_audited`。

### 5.5 跨命名空间隔离（**注明：保证在 RPC 层**）

- `rpc_cross_namespace_isolation` + `namespace_assertion_denies_cross_namespace`：ns 由宿主从 registry plugin id 推导（`canonical_namespace`），**请求携带 `ns` 字段即拒（`Denied`，无自断言 ns）**；A ns 会话读不到 B ns 的条目（`NotFound`/`Denied`，无存在性 oracle）。
- `namespace_folding_and_reserved_names` / `folding_collision_bans_all`：ASCII 折叠 + 保留名单 + 折叠冲突 ban-all（fail-closed）。
- **边界（任务要求注明）**：上述保证是 RPC 层语义（`handle_secrets_request` / `SecretsSession::assert_ns`）；物理层隔离（不同 ns → 不同 physical key `{ns}:{name}`）是它的实现基底，不是同一层保证，实机观察见 §5.6。

### 5.6 Linux 真 Secret Service 实机探针（gnome-keyring 40.0，本轮新增证据形态）

独立 scratch 探针 `p0r8-secrets-live-probe`（源码归档 `secrets-78/live-probe-crate/`，**非产品代码、不入 workspace**；pinned crates 与 eb-api Cargo.lock 逐版本一致）直连 Mars session bus 的真实 Secret Service：

| 步骤 | 结果 |
|---|---|
| `Store::new()`（= `default_backend()` Linux 臂） | **ok**（Secret Service 可达，后端组装成功） |
| 新键 get（先于 set） | `NoEntry`（→ 产品 `NotFound`） |
| `set_secret` / `get_secret` | **ok，33 字节逐字节一致**（默认集合已解锁、可写；若锁定应为 `NoStorageAccess→Locked`，fail-closed，本轮未出现该形态） |
| 跨物理键（`p0r8ns1:live-probe` ↔ `p0r8ns2:live-probe`，同 SERVICE `dev.evobuddy.secrets`） | ns2 读 ns1 的值 → `NoEntry`（物理基底隔离成立；**观察项，非 RPC 层保证本身**） |
| 清理 + 复核 | delete 后 `NoEntry`，无残留 |

探针存取使用专属键名并自清理；实测输出 `secrets-78/live-probe-output.txt`；Secret Service 环境记录 `secrets-78/secret-service-environment.txt`；EvoBuddy 侧 provenance（head、secrets.rs/Cargo.toml/设计文档 sha256、pinned 版本）`secrets-78/evobuddy-provenance.txt`。

### 5.7 零改动核对

EvoBuddy 仓库 `git status` 干净（只 clone/构建/跑测试；构建产物在未跟踪 `target/`，gitignore 内）；无文件修改、无 commit。

## 6. 与既有记录的对照

| 判定项 | PR#6 容器（linuxkit overlay/tmpfs） | round-6 Mars 原生（head 620ebae） | 本轮（head 3f9fd3c） |
|---|---|---|---|
| 全量 workspace | 39 passed（当轮事实，非稳定基线，docs/09 §3 限定） | 39/0/1 | **71/0/1**（PR#7/8 扩充后复验） |
| i2 五探针 | 5/5 | 5/5 | **5/5** |
| bind 3 条失败 | FAILED（fakeowner） | 3/3 ok | **3/3 ok（原生 + 容器 bind 两形态）** |
| 并行 10 轮 | linuxkit 不稳定 | 10/10 | **10/10** |
| 风暴探针 spurious | r2 overlay：0 | 0 | **0**（原生 + 容器三模式，legit_winner 944/961/952/966） |
| 阳性对照 | macOS APFS selfcheck 变异 | **未做（§4.2 缺口）** | **selfcheck 变异（mainline 原生）+ 产品变异（mainline 容器）** |
| Docker 全模式 | linuxkit 三模式 | 未做（无 Docker） | **overlay/tmpfs/bind/mutation 全绿（mainline）** |
| secrets（#78） | — | — | **17/17 + 真 Secret Service 实机（§5）** |

## 7. 过程问题与处置（如实）

1. **docker.io 从 Mars 不可达**：`docker build` 两次 `failed to authorize: DeadlineExceeded`（auth 端点超时）；buildkit 对 daocloud 镜像直接 HEAD 亦 401（buildkit 不走该匿名 token 流）。处置：`docker pull docker.m.daocloud.io/library/debian:bookworm-slim` 成功 → `docker tag` → **仓库原 Dockerfile** 构建。基镜像 digest `sha256:8fc23199…`；复核修复轮补采的 pull/tag/inspect 原始输出（digest 复现一致）见 `container-mainline/docker-build-attempts/daocloud-pull-rerun.txt`。属环境/网络差异，不影响镜像内容语义（同一官方镜像，不同拉取路由）。
2. **环境采集脚本两处瑕疵**（证据文件内可见，不影响判定）：`environment.txt` 的 `mem=` 字段因 zh_CN locale 下 `free -h` 列标签差异而为空——已在 `environment-addendum.txt` 补录（15GiB / 10GiB available）；`parallel-rounds-summary.txt` 的 `grep parallel-rounds-*.txt` glob 把汇总文件自身也匹配进去产生一行 grep stderr——汇总内容本身完整（10 个 exit 码 + 10 行 test result 均在）。
3. **磁盘布局新发现**：`/home/oc`（仓库所在）与 `/`（`/tmp`、Docker hostbind 所在）分属两块 ext4（`/dev/sda2` vs `/dev/nvme0n1p2`）——round-6 只记录了 `/` 的一块；对照证据已注明两块均为 mainline ext4。Docker hostbind 模式实测走的是 `/`（nvme）那块。
4. **风暴探针阳性对照改动仅作用于 scratch 副本**（`.p0-r8/fsprobe-mutated.py`），源探针与产品代码零改动；探针源 sha256 与 PR#6/mars-r6 归档逐字节一致并归档留痕。
5. **容器 rustc 版本**：容器内 rustup stable 为 1.100.1，宿主为 1.97.1——同一 head 双版本全绿，如实记录（round-5 容器为 1.100.x，同型差异）。

## 8. LLM 调用用量披露（如实）

- 全部验证路径（cargo test、fs/风暴探针、Docker 容器内运行、secrets 单元探针与实机探针）**LLM 调用 0 次**；无模型参与判定。
- 执行本轮验证的 worker agent 本身是 LLM 会话（zhipuai coding plan，glm 系列），但其调用属任务驱动机制、不在被验证系统内；会话内无 `opencode run`/模型判定步骤，无法给出精确 token 计数，如实披露为"验证路径 0 次；驱动会话 1 个（计数不可得）"。
- 无 cost 产生（无计费 API 调用）。

## 9. 未验证项与边界（沿用 + 新增）

- 沿用 docs/09/10：**F1 反向异常（双写者）仅 probe13 形状覆盖，docs/09 §7.1 待办 2 未关闭**；recheck→rename 非原子窗口未证穷尽；flock 仅同机有效。
- 本轮 mainline 结论仍限：单主机（Ubuntu 22.04 / 6.8.0-149 / ext4 ×2）、单日、rustc 1.97.1（宿主）/1.100.1（容器）；未测其他内核版本 / 非 ext4 原生盘。
- Docker 全模式是**容器内语义**（共享 mainline 内核），与原生 ext4 直跑是两条证据线；bind 模式为真实 Linux bind mount，无 fakeowner 层（对照见 §4.3）。
- 风暴探针"合成合法胜者注入"以 selfcheck 合成用例覆盖，未做独立的容器内注入运行（§3.2 如实列出）。
- #78：实机探针只覆盖 backend seam（原始字节）与默认集合**未锁**形态；锁定集合的实机 `NoStorageAccess→Locked` 路径由注入探针覆盖（§5.3），未做"实机锁集合"演练（不影响 fail-closed 结论，如实列出）。RPC 层隔离保证仅到单元探针形状；无多插件注册表实机接线（该接线在 EvoPlugin-Spec#2 phase 2 之后）。审计 0600 为单元探针证据（产品创建路径），未做实机审计文件权限抽查。
- EvoBuddy 全量 workspace 测试（935+）不在本轮范围（任务为 secrets 探针专项）；eb-api 其余 212 测试未在 Mars 复跑。

## 10. 复现

```bash
# 原生 ext4 全量 + 探针（脚本归档于 results/mars-r8/native-ext4/scripts/）
bash experiments/p0/results/mars-r8/native-ext4/scripts/mars-r8-native.sh

# Docker 全模式（mainline 内核；docker.io 不可达时先 pull+tag，见 §7.1）
# 注意：脚本首步 rm -rf "$OUT" 会清空并重建该归档目录（round-8 wrapper 与 round-5
# verify 同设计）；归档副本的 provenance 见 scripts/PROVENANCE.txt，免重跑的自测见
# scripts/dry-check.txt
bash experiments/p0/results/mars-r8/container-mainline/scripts/mars-r8-container-mainline.sh

# secrets 单元探针（EvoBuddy main）
cd EvoBuddy && cargo test -p eb-api --lib secrets::

# secrets 实机探针（scratch crate，pinned 版本同 eb-api）
cargo run --release --offline --manifest-path experiments/p0/results/mars-r8/secrets-78/live-probe-crate/Cargo.toml
```
