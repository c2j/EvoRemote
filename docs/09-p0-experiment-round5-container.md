# P0 第 5 轮：跨主机 / 跨文件系统容器化验证（container round 5）

- 日期：2026-12-19。
- 基线：`c2j/evoremote-p0-container`，HEAD `3b38717f5f91fc1d83d82f45650727c52110a681`（PR#5 `22893e6` 已合入）。
- 范围：仅新增容器验证脚本、探针副本与结果归档（`experiments/p0/container/`、`experiments/p0/p0-container-verify.sh`、`experiments/p0/results/container-r5/`）及本文件。**未修改产品代码**（`crates/evoremote-controller`、`crates/evoremote-protocol` 均无改动），未修改 EvoBuddy 仓库。
- 结论：Linux 容器原生文件系统（overlayfs、tmpfs）上全量测试与 5 个对抗探针全绿；容器内变异验证确认去掉 recheck / 去掉闩锁都会被回归测试与探针捕获。Docker Desktop macOS 宿主 bind mount（`fakeowner`）暴露两处真实跨 FS 语义差异（大小写不敏感、跨进程新建文件上的 flock 互斥失效），导致 3 条并发/锁回归测试失败——按边界要求如实归档，未改产品代码。

## 1. 环境

| 项 | 主机（macOS） | 容器 |
|---|---|---|
| 内核 / 系统 | Darwin 27.2.0 arm64 | Linux 7.0.14-linuxkit aarch64 |
| 发行版 | macOS（APFS） | Debian GNU/Linux 12 (bookworm) |
| rustc / cargo | 1.100.0 / 1.100.0 | 1.100.1 / 1.100.1 |
| Docker | Docker Desktop 29.9.2（client/server 29.9.2） | `--platform linux/arm64` |
| 镜像 | — | `evoremote-rust:bookworm`，`sha256:caace265752c68baf9e4f981cc5ac9c62134d566b26733ef338ab7d494d54779` |

完整环境记录见 `experiments/p0/results/container-r5/environment.txt`、`image.txt` 及各模式 `env.txt`。

## 2. 验证载体与命令

新增文件：

| 文件 | 作用 |
|---|---|
| `experiments/p0/container/Dockerfile` | `debian:bookworm-slim` + build-essential / python3 / rustup stable 最小 profile |
| `experiments/p0/container/p0-container-inner.sh` | 容器内入口：采集环境与挂载、FS 语义探针、把 `/repo`（只读挂载）复制到被测文件系统 scratch 后附加探针并运行测试；`mutation` 模式在 scratch 副本内做变异 |
| `experiments/p0/container/i2probes.rs` | PR#5 issue2-r1 的 5 个对抗探针副本（与原始 reviewer scratch 的差异见 §6；当前 sha256 `d93ccd620366a41d1e3d3781de81cdc05af55e8e15c32598f618725aeb169bed`） |
| `experiments/p0/p0-container-verify.sh` | 宿主入口：跑宿主基线、构建镜像、依次执行 overlay / tmpfs / bind / mutation，输出汇总 |

复现命令：

```bash
bash experiments/p0/p0-container-verify.sh
```

各模式把 `/repo` 只读挂载，源码、`TMPDIR`、`CARGO_TARGET_DIR` 全部放在被测文件系统上；探针文件复制到 `crates/evoremote-controller/tests/i2probes.rs` 以集成测试方式运行。

- `overlay`：scratch 在容器根 `/work`（overlayfs）。
- `tmpfs`：`--tmpfs /mnt/tmpfs:rw,exec,size=2g`，scratch 在 `/mnt/tmpfs`。
- `bind`：宿主 `/tmp/evoremote-p0-container-r5/hostbind` 挂到 `/hostbind`（Docker Desktop 映射为 `fakeowner`）。
- `mutation`：overlay scratch 副本中修改 `lib.rs` 后跑定向回归测试与探针，每次恢复并用 sha256 校验。

## 3. 测试结果（`cargo test --workspace` + 5 个对抗探针）

| 环境 / 文件系统 | `cargo test --workspace` | 探针单独运行（`--test-threads=1`） |
|---|---|---|
| macOS 宿主（APFS，无探针文件） | **34 passed, 0 failed, 1 ignored**（controller lib 22 + protocol 10 + doctest 2；1 ignored 为 `owner_lock_holder_helper`） | 未在宿主附加 |
| 容器 overlayfs | **39 passed, 0 failed, 1 ignored**（22 lib + 5 i2probes + 10 protocol + 2 doctest） | **5 passed, 0 failed** |
| 容器 tmpfs | **39 passed, 0 failed, 1 ignored**（22 + 5 + 10 + 2） | **5 passed, 0 failed** |
| 容器 bind（fakeowner） | **19 passed, 3 failed, 1 ignored**（controller lib 失败后 workspace 中止，protocol/doctest 未运行） | **5 passed, 0 failed** |

5 个探针均通过（overlay / tmpfs 在 workspace 与单独运行中各 5/5；bind 的 workspace 在 controller lib 阶段失败，随后单独运行 5/5）：

1. `probe1_rejected_persist_semantics`（被拒持久化语义）
2. `probe2_latched_holder_drop_is_harmless`（闩锁持有者 drop）
3. `probe3_lock_record_kind_semantics`（锁记录 kind 语义）
4. `probe4_residual_window_stress`（残余窗口 400 轮压力）
5. `probe5_open_time_replacement_detection`（同路径 inode 替换检测）

bind 模式失败的 3 条（均为并发 / flock 互斥断言，非超时或环境噪声）：

- `tests::concurrent_second_instance_gets_conflict_and_confirmed_writes_survive`：`two controllers own the same directory`
- `tests::lock_is_released_when_the_holder_is_killed`：`assertion failed: matches!(fixture.try_open(), Err(ControllerError::Conflict { existing }) if existing == held)`
- `tests::probe13_concurrent_acquire_never_yields_two_live_owners`：`two instances held the directory at the same time (left: 2, right: 1)`

原始输出归档：`experiments/p0/results/container-r5/{host-cargo-test-workspace,overlay/,tmpfs/,bind/,mutation/}` 与 `summary.txt`。

## 4. 文件系统语义对照（实测）

数据来自 `experiments/p0/results/container-r5/<mode>/fs-semantics.txt`（同一 Python 探针在三种文件系统上运行）：

| 语义 | overlayfs | tmpfs | bind（fakeowner） |
|---|---|---|---|
| fstype | `overlayfs` | `tmpfs` | `findmnt` 为 `fakeowner`；`stat -f` 报 `UNKNOWN (0x6a656a63)` |
| dev | 65 | 86 | 50 |
| fd 仍打开时 unlink+重建是否复用 inode | 否 | 否 | 否 |
| close 后 unlink+重建是否复用 inode | **是** | 否 | 否 |
| mtime 纳秒分辨率（~1ms 间隔 5 次写入） | 5 个值互异（差值 ~1.2–1.5ms） | 5 个值互异（~1.2–1.4ms） | 5 个值互异（~3.9–7.4ms） |
| 大小写不敏感 | 否 | 否 | **是** |
| 同进程双重 open + flock 互斥 | 是 | 是 | 是 |
| orphan 持锁时新 inode 路径可独立加锁（per-inode） | 是 | 是 | 是 |
| 跨进程 flock：**持锁者新建文件**后另一进程尝试 `LOCK_EX\|LOCK_NB` | `blocked errno=11` | `blocked errno=11` | **`acquired`** |
| 跨进程 flock：文件预先创建、持锁者打开已有文件 | `blocked errno=11` | `blocked errno=11` | `blocked errno=11` |
| 硬链接同 dev+ino | 是 | 是 | 是 |
| rename 覆盖 | 是 | 是 | 是 |
| chmod 0600 生效 | `0o600` | `0o600` | `0o600` |
| 目录 fsync | 是 | 是 | 是 |

### 发现 1：overlayfs / tmpfs 符合 POSIX 预期

- 控制器锁依赖的 `same_file`（持有 fd 与路径 dev+ino 比对）成立；fd 打开期间 inode 不被复用（overlayfs close 后复用 inode，不影响持锁期间比较）。
- flock 在单 inode 与跨进程路径上互斥正常，全部 39 项测试与 5 个探针通过。

### 发现 2：Docker Desktop macOS bind mount（`fakeowner`）的 flock 异常

- 跨进程场景下，若**持锁进程自己新建**锁文件（`O_CREAT|O_EXCL` 或 `O_CREAT|O_TRUNC`）并成功 `flock(LOCK_EX|LOCK_NB)`，另一进程打开同一路径后 `flock(LOCK_EX|LOCK_NB)` 仍返回成功（探针 `flock_xproc_holder_created=acquired`）；两者看到相同 dev+ino 与相同文件内容。此前 strace 也确认双方 `flock(3, LOCK_EX|LOCK_NB)=0` 均成功。
- 若文件由父进程预先创建、子进程打开已有文件再加锁，则父进程正常被拒（`blocked errno=11`）；同一进程内两次 open 也正常互斥。异常限定在「新创建路径 + 跨进程」。
- 该差异使控制器 `open` 时 `flock` 互斥失效：两个实例可同时成功取锁，直接违反 AGENTS 不变式 #8。3 条测试失败是确定性的根因表现，不是 flake；修复不在本轮范围（禁止改产品代码），按跨 FS 差异如实记录。
- 边界说明：这是 **Docker Desktop 的宿主 bind mount 层（fakeowner）** 的行为；宿主机 macOS 原生 APFS 上的 34 项测试全部通过，容器原生 overlayfs / tmpfs 也全部通过。部署含义：不要把依赖 flock 单写者不变式的控制器状态目录放在 Docker Desktop 宿主 bind mount 上；应使用 Linux 原生文件系统 / 命名卷，或在真实 Linux 主机上运行。

## 5. 容器内变异验证（overlay scratch，产品仓库只读）

原始 `crates/evoremote-controller/src/lib.rs` sha256：`3727d58ee243b4dc458805a185b380d5e3de0da7468034edfdd947182e7c90da`。

| 变异 | 变异后 sha256 | 定向回归（3 条） | probe1 | probe5 | 恢复后 |
|---|---|---|---|---|---|
| A：`still_owns_path()` 恒返回 `true`（去掉 recheck，等价修复前） | `bc0451843a60d08e3b11bd9510c56f61d66f6a1ae66dbf3426a71dc8941e1499` | 变异前 3 passed → 变异后 **0 passed / 3 failed** | 变异前 pass → 变异后 **FAILED** | 变异前 pass → 变异后 **FAILED** | sha 回到原值，3 passed |
| B：保留检测、仅移除 `needs_review` 闩锁 | `390b4ea4b5d677e0e41ba9916e74a1421da2aed87265c34f759d5271a672f2d1` | 变异前 3 passed → 变异后 **0 passed / 3 failed** | 变异前 pass → 变异后 **FAILED** | （未在变异 B 重跑） | sha 回到原值，3 passed |

定向回归 3 条为 `external_lock_deletion_stops_the_stale_holder_and_keeps_the_new_owners_writes`、`an_external_lock_replacement_is_detected_like_a_deletion`、`a_lost_lock_stays_lost_even_when_the_original_inode_returns`。变异只在容器 scratch 副本进行，`/repo` 以只读方式挂载，每次恢复后 sha256 与原实现一致。

## 6. 过程中遇到的非产品问题与处置（如实）

1. **tmpfs 首次挂载 `noexec`**：Docker `--tmpfs` 默认带 `noexec`，首次尝试时构建脚本执行报 `Permission denied (os error 13)`。根因确认后改为 `--tmpfs /mnt/tmpfs:rw,exec,size=2g`（挂载选项实测为 `rw,nosuid,nodev,relatime,size=...`，无 `noexec`），本轮所有归档结果为修正后的正式运行。
2. **probe4 探针自身的时序竞态**：原始 reviewer 探针（sha256 `0a20ae5bf97487f1157abdc5c276db1843bd07ecd9ba740f257e711fea8cafbf`）中，A 在紧循环里反复向 `Quiescing` 做 transition。若 A 的第一次写先于 hammer 线程 unlink 锁成功，第二次对同一 phase 的 transition 会被状态表拒绝为 `InvalidTransition`，原探针把它当作 `unexpected A error` panic；在 tmpfs 高速路径的默认并行测试中命中过一次。根因是探针假设「hammer 一定先于 A 第一次写入完成」，不是产品逻辑错误（第一次写入时锁仍有效，成功合法；同 phase 重试被拒也是状态表正确行为）。
   - 处置：容器副本仅在 probe4 增加一个匹配分支，把 `InvalidTransition` 计为一次已持久化的审计拒绝写入并继续 500 次循环（锁丢失仍由 `OwnerLockReplaced` 判定并 `break`）；400 轮并发结构、hammer/challenger 流程与断言不变。probe1/2/3/5 逐字节未改。容器副本当前 sha256：`d93ccd620366a41d1e3d3781de81cdc05af55e8e15c32598f618725aeb169bed`。
3. **bind 模式 3 条失败**：见 §4 发现 2，原因已定位为 fakeowner 跨进程新建文件 flock 异常，非偶发；归档失败输出，不改产品代码。

## 7. 结论与边界

- Linux 原生文件系统（overlayfs、tmpfs）验证通过：全量测试（含 5 个对抗探针）39 passed / 1 ignored，探针单独 5/5。
- 变异验证有效：去掉 persist 前 recheck 或去掉 `needs_review` 闩锁，定向回归 3 条与探针均失败；恢复后全绿。
- 跨 FS 结论：容器默认 overlayfs 与 tmpfs 语义一致；Docker Desktop macOS bind mount（fakeowner）在「大小写敏感」与「跨进程新建文件 flock 互斥」上不同，后者会让控制器的单写者不变式失效（3 条测试失败）。该差异已如实归档，未修改产品代码。
- 残余边界（沿用 docs/08）：recheck→rename 仍非原子（probe4 400 轮通过只说明未命中，不证明窗口不存在）；flock 仅同机有效，不是跨主机 fencing；未在非 Unix 平台实跑。
- 资源与调用：容器内未调用任何 LLM/agent（0 次，限额 30）；本任务 LLM 调用总计 0 次。

## 8. 复现

```bash
# 完整验证（宿主基线 + 镜像构建 + overlay/tmpfs/bind + mutation）
bash experiments/p0/p0-container-verify.sh

# 结果目录
ls experiments/p0/results/container-r5/
```
