# Mars-V2 真机验证：E4 / E7-min / dsh 三重启形态持久 Fence 探针

- 日期：2027-01-01 至 2027-01-02（真机实测窗口，时间戳均为 Mars 本机 `date -Ins` 输出，UTC+8）
- 执行机：Mars（自控服务器，Ubuntu 22.04.5，Linux 6.8.0-149-generic x86_64，根文件系统 ext4，磁盘 94% 已用/约 28–30 GiB 可用，全程未写满宿主盘）
- 目的：按 docs/14 缺口 6 验收门「重启专属持久 fence 探针（E7-min/M1 必过，三形态无例外）」与 docs/19 §4.2 Mars 解锁路径，在 Mars 真机复验 EvoRemote Controller（E2）/Runner（E4）与反向交接（E6-min/E7-min）持久 fence 的三重启形态；同时回填 deepseek-harness（dsh）session 转移 fence 的 Mars 原生 ext4 证据（dsh 验收报告 §7 遗留的「Mars 上电回填」清单）。
- 结论先行：**12/12 轮全部通过**（EvoRemote 原生 3 轮 + EvoRemote 容器 3 轮 + dsh 原生 3 轮 + dsh 容器 3 轮；dsh 单测/构建/双安装 e2e 另行通过）。三形态每次恢复后，旧凭据/旧 epoch 启动消息/旧 epoch 写请求全部被拒绝且落审计，权威状态（owner/epoch/fence/任务）跨重启一致，无假成功、无未授权副作用。
- 诚实边界（摘要）：本报告不覆盖 M1 端到端实跑/镜像签名/ENOSPC（归 Mars-V1/V3）；EvoRemote 容器形态与 dsh 容器形态共享宿主内核（非 VM/物理断电重启）；dsh 真实模型端到端仍未验证（无有效 DEEPSEEK_API_KEY）；dsh 无独立守护进程，形态 1 以「会话持有进程 kill -9 + 新进程重放」等效（映射见 §6.1）。详见 §8。

## 0. 判定表

| 子项 | 判定 | 证据 |
|---|---|---|
| EvoRemote 形态 1（Controller 守护进程 kill -9 重启）×3 轮 | **成立** | §4.2、`results/round-{1,2}-native/`（form1）、`results/round-3-mixed-native/`（mixed-b）；旧 token 401 `runner_credential_rejected`，旧 epoch 409 `epoch_fenced`，凭据重放 409 `credential_replayed`，task epoch=3 / fenced=[1,2] |
| EvoRemote 形态 2（Runner 进程重启，守护进程存活）×3 轮 | **成立** | §4.2、同上目录（form2 / mixed-a）；Runner 子进程 `rejected_code=epoch_fenced`、`frozen=true`、`freeze_reason=controller_epoch_fenced`、effects=2 / audits=13（零新副作用），重注册 token 不变（控制器未重启时） |
| EvoRemote 形态 3（容器整机重建）×3 轮 | **成立** | §4.3、`results/container-round-{1,2,3}/`；`docker kill -s KILL` exit 137，同持久卷新容器 replay 全拒绝，`pre_restart_audit_persisted=true`，authority sha256 跨 kill 一致 |
| 混合顺序轮（≥1） | **成立** | §4.4、`results/round-3-mixed-native/`（同世界先形态 2 后形态 1）；容器轮内部即「整机 kill→重建→重放→Runner 重启→再重放」混合序列 |
| 拒绝均落审计 | **成立** | §5、`results/round-*-native/{form1,form2,mixed-a,mixed-b}-audit.json`、容器 `replay-result.json`；六类 `rejected:epoch_fenced` + `rejected:credential_replayed` + `rejected:runner_credential_rejected` 逐条在卷 |
| dsh 形态 1'（会话持有进程 kill -9 + 新进程）×3 轮 | **成立** | §6.2、`results-dsh/native-round-{1,2,3}/`（kill exit_status=137 → verify：`SessionOwnershipLostError`、read 允许、log 字节不变） |
| dsh 形态 2'（旧写租约存活被 fence）×3 轮 | **成立** | 同上（old-handle：append/flush `SessionOwnershipLostError`；old-handle-post-exit：新进程 open(write) 拒绝；handoff：第二写者 `SessionAlreadyOwnedError`） |
| dsh 形态 3'（容器整机重建）×3 轮 | **成立** | §6.3、`results-dsh/container-round-{1,2,3}/`；`docker kill -s KILL` exit 137 → 重建容器同命名卷（ext4）fence/日志持久、写拒读允；round 3 另含 `docker restart -t 0` 同容器进程重启形态 |
| dsh Mars 回填清单（build/单测/e2e/原生 ext4 语义） | **成立** | `results-dsh/build-gates.log`（9 gates passed）、`unit-tests-jsonl.log`（768 passed/1 skipped）、`e2e-session-transfer.log`（1 passed）、各轮 `primitives.json`（EEXIST/0600/原子 rename/ENOTDIR/损坏 fence fail-loud） |
| 全量 runner 测试套件（含本轮新增探针测试） | **成立** | `cargo test --locked -p evoremote-runner` EXIT=0；m1_restart_probe 6/6（原 5 + 新增 mixed-order 1） |

## 1. 环境指纹

- 主机：`Linux Mars 6.8.0-149-generic #149~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC x86_64`；`NAME="Ubuntu" VERSION="22.04.5 LTS"`；根分区 `/dev/nvme0n1p2 457G 405–407G 28–30G 94%`，`findmnt -o FSTYPE /` = `ext4`。
- Rust：`rustc 1.97.1 (8bab26f4f 2026-07-14)`、`cargo 1.97.1`（Mars 本机工具链）。
- Docker：`Docker version 29.10.2, build 57d3ebd`；EvoRemote 探针镜像 `evoremote-rust:bookworm` = `sha256:ebce98b29fb0…`（amd64，2026-12-20 构建，Mars 本地既有）；dsh 探针镜像 `node:22-bookworm-slim`（本轮 `docker pull`，digest `sha256:c88745c2…`）。
- Node（dsh）：`/home/c2j/.nvm/versions/node/v22.21.1/bin/node`（v22.21.1，满足 `^22.19 || >=24`）；容器内 node v22.24.0。
- pnpm：`pnpm@11.28.5`（corepack 0.34.0）；仓库锁文件安装（`--frozen-lockfile`，10m 3.1s，EXIT=0）。
- 仓库 A（EvoRemote）：`origin/main` = `575efd3`（M2 Controller hardening，#27）。分支 `c2j/mars-v2-verify`，自 `origin/main` 创建，HEAD=`575efd3442ab15ccb5a5ac07ea8c86ac1ea8cb5f`。
- 仓库 B（deepseek-harness）：`git clone git@github.com:c2j/deepseek-harness.git`，默认分支 `master`（该仓库无 `main` 分支；任务表述「checkout main 最新」按仓库实际默认分支 master 最新执行），HEAD=`fb0a35242d2bdfe4c81a050b13aa5deb2b318c13`（Merge PR #2 dsh-container-probe），工作区干净（dsh 仓库零改动、零提交；探针脚本全部放在 EvoRemote 仓库证据树内）。
- dsh 原生预构建：用仓库自带 `node native/system/scripts/build.ts` 在 Mars 编译 linux-x64 全套（`musl-gcc` 静态 `landlock-run` + gcc Node-API `bin/glibc/system.node`、`bin/musl/system.node`）；sha256 见 `results-dsh/native-addon-provenance.txt`（glibc addon `4524f99a…`、landlock-run `7f72b0c6…`）。
- 并发工作区说明：Mars 主 checkout `/home/oc/robot_workspace/Evo_umbraller/EvoRemote` 同时驻有并发任务 Mars-V1 的 agent（其 `cargo test --workspace` 于 2027-01-01 22:58–23:04 在该 checkout 运行，EXIT=0）。为避免共享 HEAD/提交竞争，本轮使用同仓库 git worktree `EvoRemote__worktrees/mars-v2-verify`（同一 `.git`，分支 `c2j/mars-v2-verify`，基点同为 575efd3；文件内容与主 checkout 完全一致，探针全部在 worktree 内运行）。

## 2. 本轮新增资产（与 diff 严格一致）

EvoRemote 仓库（分支 `c2j/mars-v2-verify`，本地 commit，不 push/不开 PR/不合并）：

1. `crates/evoremote-runner/tests/m1_restart_probe.rs`（修改，两处均为增量、默认行为不变）：
   - 新增 env 门控证据落盘：`EV_M1_PROBE_EVIDENCE_DIR` 存在时，每个重放阶段额外写 `<tag>-replay-report.json`（含全部响应码/错误码）、`<tag>-audit.json`（完整审计卷）、`<tag>-task.json`、`<tag>-task-events.json`、`<tag>-authority-sha256.txt`、`<tag>-meta.json`（墙钟时间戳/进程号）；未设该变量时与既有测试逐字节同路径（原 5 个测试的断言语义零改动）。
   - 新增测试 `m1_restart_probe_mixed_order_form2_then_form1`：同一持久化世界里先形态 2（Runner 子进程带原始 token 重放旧 epoch 启动，Controller 存活未重启）后形态 1（Controller SIGKILL 重启、incarnation 轮换后再重放）。新增辅助 `alive_token_epoch_rejections`：Controller 未重启时原始 runner 凭据**仍然有效**（freeze-report 200 锚点），此时旧 epoch claim/ack/dispatch/event/cancel/reconcile 全部 409 `epoch_fenced`、已消费 forward/reverse ready 凭据重放 409 `credential_replayed`——证明拒绝权威是持久 fence 而非凭据失效。
2. `experiments/mars-v2/restart-fence/run_native_restart_round.sh`（新）：单轮原生形态 1/2 驱动（命令、时间戳、退出码、`round-summary.txt`）。
3. `experiments/mars-v2/restart-fence/run_container_restart_probe_v2.sh`（新）：形态 3 容器整机重建编排，是 M1 既有脚本 `experiments/m1/restart-probe/run_container_restart_probe.sh` 的参数化副本（同固定镜像 `evoremote-rust:bookworm`、同 kill/rebuild/replay 判定；容器名/固定路径换为 `evoremote-mars-v2-*`，证据目录参数化，避免覆盖已提交的 M1 证据 `experiments/m1/results/restart/`；并按 Mars 非 root docker 用户加 `--user`，原因见 `results/attempts.txt`）。
4. `experiments/mars-v2/restart-fence/run_mars_v2_evoremote_restart_probes.sh`（新）：总驱动（环境指纹 + 3 原生轮 + 3 容器轮 + 汇总）。
5. `experiments/mars-v2/restart-fence/dsh/dsh_verify_session.mjs`（新）：对指定 session 的新进程写拒绝/读允许/fence/日志哈希/权限校验（dsh 侧零仓库改动的补充取证脚本）。
6. `experiments/mars-v2/restart-fence/dsh/run_dsh_native_round.sh`、`dsh/run_dsh_container_round.sh`（新）：dsh 原生/容器轮驱动。
7. `experiments/mars-v2/restart-fence/results/`（EvoRemote 证据）与 `results-dsh/`（dsh 证据）：每轮目录含 `round-summary.txt`（命令/退出码/时间戳）、探针 JSON、审计卷、驱动日志。
8. 本报告 `docs/27-mars-v2-restart-fence.md`。

dsh 仓库：**零改动**（`git status` 干净；`pnpm install`/`build`/`native build.ts` 产物均为 gitignore 的构建输出，linux-x64 预构建由仓库自带脚本编译，见 `results-dsh/native-addon-provenance.txt`）。

## 3. 验证语义基线（对照文档）

- docs/01 §10.1/§10.3（权威事务）：控制域内执行链唯一权威 owner；「恢复旧数据库……必须定义控制面 incarnation、旧凭据吊销」——形态 1 实测 Controller 重启即 incarnation 轮换，旧 incarnation 签发的 runner 凭据全部 `active=false`（`execution.rs` 重启对账），重放得 401；「本地不得以缓存、超时或旧凭据自行恢复写入」——形态 2 实测 Runner 进程重启后本地持久 store 重载，`begin_attempt` 被控制器 409 拒绝后**锁存冻结**（`frozen=true`、`freeze_reason=controller_epoch_fenced`），不自行解冻、不新增 effect/attempt。
- docs/11（导入安全语义）：权威存储缺失/损坏不得当空状态、冲突拒绝、持久优先——容器 replay 断言恢复的 `authority.json` sha256 与 kill 前一致（`ready.json`/`authority-after-reverse.json`），task/审计/幂等域跨 kill 保留；dsh 侧损坏 fence 抛 `SessionPersistenceCorruptionError`（primitives 实测）。
- docs/14 缺口 6 验收门 / docs/19 §4.1 固定编排：三形态无例外、每形态后重放旧远端凭据/旧 epoch 启动消息/旧 epoch 写请求、任一形态复活旧 writer 即判失败。

## 4. EvoRemote 三重启形态（真机实测）

### 4.1 通用前置（每轮）

每轮由 `run_native_restart_round.sh`/`run_mars_v2_evoremote_restart_probes.sh` 驱动：`cargo test --locked -p evoremote-runner --test m1_restart_probe -- <test> --exact --nocapture`，`EV_M1_PROBE_EVIDENCE_DIR` 指向该轮证据目录。探针测试内完成完整正向交接 → 反向回迁 commit（owner=local_runner、epoch 2→3、`active_fenced_epochs=[1,2]`、`pre_restart_audit` 为 seq 46 `commit/applied "execution right committed: epoch 2 -> 3"`，`authority_sha256_after_reverse=sha256:0c15a3dc…`）后才进入重启形态，随后重放。时间戳/退出码见各轮 `round-summary.txt`（如 round-1：started 2027-01-02T01:04:18+08:00，exit_code=0，`test result: ok. 1 passed`）。

### 4.2 形态 1（Controller 守护进程 kill -9 重启）与形态 2（Runner 进程重启，守护进程存活）

驱动测试 `m1_restart_probe_controller_kill9_and_runner_process_restart`（子进程 Controller：`ControllerChild::kill9_and_wait` 断言 `status.signal()==Some(9)`；重启后 PID 不同、同持久化 authority 路径）。

每轮实测（3 轮，逐轮证据目录）：

| 轮 | 目录 | 形态顺序 | 退出码 |
|---|---|---|---|
| round-1-native | `results/round-1-native/` | 形态1 → 形态2 | 0（1 passed） |
| round-2-native | `results/round-2-native/` | 形态1 → 形态2 | 0（1 passed） |
| round-3-mixed-native | `results/round-3-mixed-native/` | **形态2 → 形态1（混合）** | 0（1 passed） |

形态 1 后重放结果（三轮一致，`form1-replay-report.json` / `mixed-b-replay-report.json`）：

- 旧 runner token（重放旧凭据/lease）：`old_token_dispatch`/`old_token_freeze_report` = **401 `runner_credential_rejected`**（incarnation 轮换吊销）；重注册得新 token（`new_token_changed=true`，且 ≠ 旧 token）。
- 旧 epoch（2）启动消息：`claim_start`/`ack_start` = **409 `epoch_fenced`**；旧 epoch 写/事件/取消/对账：`dispatch`/`report_event`/`report_cancel_status`/`reconcile` = **409 `epoch_fenced`**；旧事件未入任务流（`old_epoch_event_absent=true`）。
- 已消费 ready 凭据（forward 与 reverse）重放 commit = **409 `credential_replayed`**。
- 权威状态一致：`task_execution_epoch=3`、`active_fenced_epochs=[1,2]`、`pre_restart_audit_persisted=true`、六类 `rejected:epoch_fenced` 审计行在卷。
- Runner 子进程重放（形态 2 实测，`form2-runner-child.json` / `mixed-a-runner-child.json`）：`rejected_code=epoch_fenced`、`frozen=true`、`freeze_reason=controller_epoch_fenced`、`attempt_state=Stopped`、`effects=2`、`audits=13`（与回迁前快照一致，零新副作用）；Controller 未重启时 token 不变（`new_token_changed=false`）——凭据有效而写仍被 fence 拒绝，证明权威在持久状态而非进程内存。
- 混合轮（round-3）形态 2 先行的专属锚点（`mixed-a-replay-report.json`）：原始 token freeze-report **200**（凭据存活）+ 六项 409 `epoch_fenced` + 双凭据 409 `credential_replayed` + epoch/fenced/审计持久；随后形态 1 全量重放通过（`mixed-b-*`）。

### 4.3 形态 3（容器整机重建，等效服务器重启）

`run_container_restart_probe_v2.sh`（M1 编排的参数化副本）：容器内跑整套服务（Controller 守护 + setup 测试进程持有 Runner 状态于持久卷 `/probe`），`docker kill -s KILL evoremote-mars-v2-server-node`（`killed-inspect.json`：`exit_code=137`）→ `docker rm` → 同持久卷、新 hostname 的新容器跑 `m1_restart_probe_container_replay`。

| 轮 | 目录 | 退出码 | 关键输出 |
|---|---|---|---|
| container-round-1 | `results/container-round-1/` | 0 | `M1_CONTAINER_SETUP_READY` → kill exit 137 → `M1_CONTAINER_REPLAY_OK`；`test result: ok. 1 passed` |
| container-round-2 | `results/container-round-2/` | 0 | 同上 |
| container-round-3 | `results/container-round-3/` | 0 | 同上 |

replay 容器实测（三轮一致，`replay-result.json`）：恢复的 authority sha256 = `sha256:888117c0…` 与 kill 前 `ready.json` 一致；旧 token 401、六项 409 `epoch_fenced`、双凭据 409 `credential_replayed`、epoch 3 / fenced [1,2] / 审计持久；容器内 Runner 子进程重启（`runner-result-container.json`）`epoch_fenced` + frozen + effects=2。每轮内部即混合序列：整机 kill → 重建 → 重放 → Runner 进程重启 → 再重放（`controller_restart_replay` 与 `runner_process_restart_replay` 两段）。

### 4.4 混合顺序矩阵（汇总）

| 顺序 | 轮 |
|---|---|
| 形态1 → 形态2 | round-1-native、round-2-native |
| **形态2 → 形态1**（同世界） | round-3-mixed-native（phase A/B） |
| **整机 kill → 重建 → 重放 → Runner 重启 → 再重放** | container-round-1/2/3 |

各形态轮次计数：形态 1 = 3（round-1、round-2、round-3 phase B）；形态 2 = 3 原生（round-1、round-2、round-3 phase A）+ 3 容器内（每容器轮一段）；形态 3 = 3（container-round-1/2/3）。

## 5. 拒绝审计样例（`results/round-1-native/form2-audit.json` 等逐轮在卷）

- `runner_authenticate / rejected:runner_credential_rejected` — "runner credential is unknown, revoked, or tied to an old controller incarnation"（seq 48/49）
- `claim_start / rejected:epoch_fenced` — "old epoch start message replayed"（seq 50）
- `ack_start / rejected:epoch_fenced` — "old epoch start confirmation replayed"（seq 51）
- `dispatch / rejected:epoch_fenced` — "old epoch write request rejected by persistent fence"（seq 52）
- `report_event / rejected:epoch_fenced` — "old epoch write/event request rejected by persistent fence"（seq 53）
- `report_cancel_status / rejected:epoch_fenced` — "old epoch cancel status rejected"（seq 54）
- `reconcile / rejected:epoch_fenced` — "wrong epoch reconcile leaves runner frozen"（seq 55）
- `commit / rejected:credential_replayed` — "migration is already committed"（seq 56/57，forward/reverse 两笔）
- 重启前权威审计跨重启保留：`commit / applied` — "execution right committed: epoch 2 -> 3"（seq 46，rv-rst-mig）

（控制器时钟为探针固定合成时钟 1700000000000；`-meta.json` 内 `wall_clock_unix_ms` 为真实墙钟。）

## 6. dsh（deepseek-harness）三重启形态（真机实测）

### 6.1 形态映射（如实）

dsh 没有独立 Controller 守护进程：持久权威 = 会话目录内 fence sidecar（`session.fence.json`，0600）+ 目录级 POSIX flock + JSONL 日志（0600，目录 0700）。三形态映射：

- 形态 1'（守护/会话进程 kill -9 重启）：持有写租约的会话进程被 `kill -9`（宿主 `wait` exit_status=137 / 容器 exit_code=137），「重启」= 新进程重放写打开。新进程被 `SessionOwnershipLostError`（非 `SessionAlreadyOwnedError`）拒绝——内核已在进程死亡时释放 flock，拒绝只能来自磁盘上的持久 fence；读打开仍允许、日志字节不变。
- 形态 2'（旧会话写者仍在运行，旧 lease 被拒）：旧 write handle 存活时外部进程写 handed-off fence（epoch 1），旧 handle 后续 `append`/`flush` 均 `SessionOwnershipLostError` 且日志字节不变；旧 handle 进程退出后的任意新进程同样被拒（权威从未下线）。
- 形态 3'（容器整机重建）：`docker kill -s KILL` 持有容器 → 新容器挂同一命名 ext4 卷重建 → fence/日志/权限持久、写拒读允；round 3 另含 `docker restart -t 0`（强制杀后同容器重启）形态。

### 6.2 原生轮（宿主 ext4，真机直接实测）

驱动 `dsh/run_dsh_native_round.sh`；每轮目录含 `round-summary.txt`（命令/退出码/时间戳）、`primitives.json`、`old-handle.json`、`old-handle-post-exit.json`、`setup.json`、`restart-holder.json`、`handoff.json`、`kill.txt`、`verify.json`。

| 轮 | 目录 | 顺序 | 结果 |
|---|---|---|---|
| native-round-1 | `results-dsh/native-round-1/` | old-handle → holder/kill | 全步骤 exit 0 |
| native-round-2 | `results-dsh/native-round-2/` | 同上 | 全步骤 exit 0 |
| native-round-3 | `results-dsh/native-round-3/` | **reversed（holder/kill → old-handle，混合）** | 全步骤 exit 0 |

每轮关键实测（三轮一致）：

- Mars 原生 ext4 语义（`primitives.json`）：独占创建二次 `EEXIST`、临时/目标 0600、fsync+rename 原子替换无残留、`ENOTDIR` 透传、fence 往返、损坏 fence `SessionPersistenceCorruptionError`。
- 旧租约拒绝（形态 2'）：`old-handle.json` — `appendRejected=true`/`appendErrorName=SessionOwnershipLostError`、`flushRejected=true`、`logUnchanged=true`、fence `handed-off` epoch 1。
- 跨进程第二写者被 flock 阻止：`handoff.json` — `secondWriterRejected=true`/`SessionAlreadyOwnedError`、日志字节不变。
- kill -9：`kill.txt` — `kill -9 rc=0 wait exit_status=137`（如 native-round-1：holder_pid=645618，2027-01-02T01:14:31+08:00）。
- 新进程重放（形态 1'）：`verify.json` — `writeRejected=true`/`SessionOwnershipLostError`、`readAllowed=true`（`turn/start`/`turn/end` 可读）、`logUnchanged=true`、fence/权限 `700/600/600` 持久。
- 旧 handle 会话的全新进程同样被拒：`old-handle-post-exit.json` — `writeRejected=true`/`SessionOwnershipLostError`、读允许。

### 6.3 容器轮（Mars docker，node:22-bookworm-slim，命名 ext4 卷）

驱动 `dsh/run_dsh_container_round.sh`；round 1/2 用 kill 形态，round 3 用 restart 形态（混合：`docker restart -t 0` 强杀同容器重启 → `docker rm` → 重建容器）。

| 轮 | 目录 | kill 形态 | 结果 |
|---|---|---|---|
| container-round-1 | `results-dsh/container-round-1/` | kill | 全步骤 exit 0 |
| container-round-2 | `results-dsh/container-round-2/` | kill | 全步骤 exit 0 |
| container-round-3 | `results-dsh/container-round-3/` | **restart（混合）** | 全步骤 exit 0 |

每轮关键实测：`killed-inspect.txt` exit_code=137；重建容器 `verify.json` — fence `handed-off` epoch 1 持久、`writeRejected=true`/`SessionOwnershipLostError`、读允许（2 事件）、logSha256 `3eeb5c14…` 不变、`mounts: /dev/nvme0n1p2 on /probe/volume type ext4`（命名卷落在 Mars 根 ext4 设备）、权限 `700/600/600`；`old-handle-recreated.json` — 重建后另一会话（old-handle-live）新进程写打开同样被拒。round 3 `restart-phase.json` — `docker restart -t 0` 后同容器新进程（新 procStart）`writeRejected=true`/`SessionOwnershipLostError`、读允许、日志不变。原始 fence/日志字节由取证容器从命名卷拷出（`./probe/volume/…` 路径见 `volume-files.txt`）。

### 6.4 dsh Mars 回填清单其余项（验收报告 §7 遗留）

- `pnpm install --frozen-lockfile`：EXIT=0（10m 3.1s）。
- `pnpm run build`：**9 gates passed, 0 failed**（140.58s；`results-dsh/build-gates.log`）。
- JSONL 持久化/fence 单测：`vitest run packages/session/session-persistence-jsonl/tests` — **21 文件 / 768 passed / 1 skipped**（`unit-tests-jsonl.log`）。
- 双安装端到端 `apps/cli/tests/session-transfer.e2e.ts`（mock provider）：**1 passed**（57.7s；`e2e-session-transfer.log`）——含「transfer 后源端复活写入被拒（`write ownership was lost`、零模型请求、源日志字节不变）」。首轮失败根因（linux-x64 缺 `bin/landlock-run` 预构建）已定位并用仓库自带 `native/system/scripts/build.ts` 构建（musl-gcc 静态 landlock-run + Node-API flock）后复跑通过，非 flake 重跑。
- Linux 语义/原生 ext4：§6.2 primitives 每轮实测。

## 7. 通过 / 失败 / 缺口

- **通过**：§0 判定表全部成立；EvoRemote runner 全量测试（含新增 mixed-order 探针）EXIT=0；M1 既有证据（`experiments/m1/results/`）本轮零覆盖改动。
- **失败**：无未决失败。过程性失败 2 起（探针编排环境问题，非产品缺陷）：容器以 root 运行导致卷内 0600 状态文件宿主不可读/不可清理 → `--user` 修复；相对路径证据目录被 docker 当卷名（exit 125）→ 绝对路径化修复。根因、修复与记录见 `results/attempts.txt`，记录轮均为修复后重跑。
- **缺口**（如实）：
  1. EvoRemote 形态 3 与 dsh 形态 3' 均为容器级整机重建（共享宿主内核 6.8，docs/14 允许的等效编排）；未做 VM 快照恢复/物理断电/内核崩溃语义（与 docs/19 §4.3 边界一致，保留为 Mars-V3/生产部署项）。
  2. EvoRemote 探针 Runner 用 fake ACP agent（`evoremote-fake-acp-agent`），非真实 OpenCode/ACP 会话（M1 基线同边界）；E5 UI/真实 agent 未在本轮范围。
  3. dsh 真实模型端到端未验证（无有效 DEEPSEEK_API_KEY；e2e 为本地 mock provider，与 dsh 验收报告 §9 一致）；密钥恢复后补真实 provider 链路。
  4. dsh 仓库本轮零改动零提交（任务仅要求 EvoRemote 报告/提交）；dsh 探针脚本与证据存于 EvoRemote 仓库 `experiments/mars-v2/restart-fence/`。
  5. Mars 宿主重启（物理 reboot）未执行：形态 3 以 docs/14 缺口 6 / docs/19 §4.1 写死的容器级整机重建等效编排替代（任务原文允许），不宣称覆盖宿主内核级重启。
  6. 并发任务说明：Mars-V1 agent 同时在主 checkout 工作（其全量测试 EXIT=0）；本轮全部在 git worktree `EvoRemote__worktrees/mars-v2-verify` 执行，主 checkout 与 M1 证据未被触碰。

## 8. 诚实边界

- 本报告不覆盖：M1 端到端一键转移实跑（条件 A/B/C/D）、镜像签名/供应链门禁、ENOSPC/磁盘故障注入——按分工归 Mars-V1/V3，不在本轮声明范围。
- Controller 守护进程「重启」在本轮 = 同机同数据路径新进程（探针 kill -9 + 重启，PIDs 断言不同）；未验证 systemd 等宿主进程托管策略下的自动拉起行为（生产部署项，docs/19 §4.3 边界一致）。
- 权威一致性证据边界：原生轮以 task 视图（epoch/fenced_epochs/审计卷/authority sha）+ Runner 本地 store 快照（effects/audits/attempt 状态）对账；容器轮额外有 kill 前后 authority sha256 相等断言（测试内 `assert_eq!`）。未做跨机/分布式存储一致性（设计上单权威事务，docs/01 §10.3）。
- dsh fence 的「旧版本 harness 不识别 sidecar 仍可写」限制依旧（dsh 验收 §9），本轮未复验该攻击面。
- 时间戳口径：控制器内部时间为探针合成时钟（固定 1700000000000，便于审计序列对照）；每份证据的 `-meta.json`/`round-summary.txt` 记录真实墙钟。

## 9. 复现（Mars）

```sh
cd /home/oc/robot_workspace/Evo_umbraller/EvoRemote__worktrees/mars-v2-verify
# EvoRemote 三形态 ×3 轮（含混合轮与容器轮）
bash experiments/mars-v2/restart-fence/run_mars_v2_evoremote_restart_probes.sh
# 单轮原生 / 单轮容器
bash experiments/mars-v2/restart-fence/run_native_restart_round.sh <dir> <test> [label]
bash experiments/mars-v2/restart-fence/run_container_restart_probe_v2.sh <dir>
# dsh 三形态（先完成 pnpm install/build/native build.ts，见 results-dsh/environment.txt）
bash experiments/mars-v2/restart-fence/dsh/run_dsh_native_round.sh <dir> [standard|reversed]
bash experiments/mars-v2/restart-fence/dsh/run_dsh_container_round.sh <dir> <n> [kill|restart]
# dsh 单测/e2e
cd /home/oc/robot_workspace/Evo_umbraller/deepseek-harness && ./node_modules/.bin/vitest run packages/session/session-persistence-jsonl/tests
./node_modules/.bin/vitest run --config vitest.e2e.config.ts apps/cli/tests/session-transfer.e2e.ts
```

证据树：`experiments/mars-v2/restart-fence/results/`（EvoRemote，6 轮）、`experiments/mars-v2/restart-fence/results-dsh/`（dsh，6 轮 + 构建/单测/e2e/环境与 addon 溯源）。
