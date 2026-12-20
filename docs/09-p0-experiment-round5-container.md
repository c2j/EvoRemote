# P0 第 5 轮：跨主机 / 跨文件系统容器化验证（container round 5）

- 日期：2026-12-19。
- 基线：`c2j/evoremote-p0-container`，HEAD `81665f9`（r2 修订基于该 head；原归档基线 `3b38717f5f91fc1d83d82f45650727c52110a681`，PR#5 `22893e6` 已合入）。
- 范围：仅新增/修订容器验证脚本、探针与结果归档（`experiments/p0/container/`、`experiments/p0/p0-container-verify.sh`、`experiments/p0/results/container-r5/`、`experiments/p0/results/container-r5-r2/`）及本文件。**未修改产品代码**（`crates/evoremote-controller`、`crates/evoremote-protocol` 均无改动），未修改 EvoBuddy 仓库。
- r2 修订说明：按 PR#6 审核 6-r1（verdict=RequestChanges）补齐 F1 记录（§4 发现 3）、在 fs-semantics 探针中加入争用风暴检查项（§6.4、§2、§4）、修订 §7 结论与部署指引，并将真实 Linux 主机复跑列为显式待办（§7.1）；新增 overlay 模式复核归档 `experiments/p0/results/container-r5-r2/`。
- 结论（r2 修订）：2026-12-19 首轮运行在容器 overlayfs/tmpfs 上全量测试与 5 个对抗探针全绿，**但 39 passed / 1 ignored 是该轮运行事实，不是可稳定复现的安全基线**。审核 6-r1 同机同镜像复跑出现 tmpfs 失败并报告 F1（linuxkit `7.0.14-linuxkit` flock 假性 EWOULDBLOCK，见 §4 发现 3）；r2 严格探针在 overlayfs/tmpfs/原生 macOS 上均未复现假性失败，并发现并行套件失败与 `lock_is_released_when_the_holder_is_killed` 派生子进程窗口高度相关（§4 发现 3、§6.5）。当前环境的可信 flock 语义基线只认 **mainline 内核真实 Linux 主机**（待补测，§7.1）；Docker Desktop macOS（linuxkit）无论 bind mount 还是容器原生 overlayfs/tmpfs 均不作数。Docker Desktop macOS 宿主 bind mount（`fakeowner`）另有两处确定性跨 FS 语义差异（大小写不敏感、跨进程新建文件上的 flock 互斥失效），导致 3 条并发/锁回归测试失败，已如实归档，未改产品代码。

## 1. 环境

| 项 | 主机（macOS） | 容器 |
|---|---|---|
| 内核 / 系统 | Darwin 27.2.0 arm64 | Linux 7.0.14-linuxkit aarch64 |
| 发行版 | macOS（APFS） | Debian GNU/Linux 12 (bookworm) |
| rustc / cargo | 1.100.0 / 1.100.0（r2 主机复跑实测 1.100.0 / 1.100.0） | 1.100.1 / 1.100.1 |
| Docker | Docker Desktop 29.9.2（client/server 29.9.2） | `--platform linux/arm64` |
| 镜像 | — | `evoremote-rust:bookworm`：首轮 `container-r5` 为 `sha256:caace265752c68baf9e4f981cc5ac9c62134d566b26733ef338ab7d494d54779`；r2 重新构建的 `container-r5-r2` 为 `sha256:f5285dfbca80301e69a0e6ccd0c02262fabdc152ac642e466f78079c5af1878e`（同一 Dockerfile 每次构建 attestation manifest 变化导致 image ID 不同；各归档 `image.txt` 为准） |

完整环境记录见 `experiments/p0/results/container-r5/environment.txt`、`image.txt` 及 `container-r5-r2/` 下同名环境与镜像记录、各模式 `env.txt`。

## 2. 验证载体与命令

新增/修订文件：

| 文件 | 作用 |
|---|---|
| `experiments/p0/container/Dockerfile` | `debian:bookworm-slim` + build-essential / python3 / rustup stable 最小 profile |
| `experiments/p0/container/p0-container-inner.sh` | 容器内入口：采集环境与挂载、FS 语义探针（r2 起含 flock 争用风暴检查）、把 `/repo`（只读挂载）复制到被测文件系统 scratch 后附加探针并运行测试；`mutation` 模式在 scratch 副本内做变异 |
| `experiments/p0/container/i2probes.rs` | PR#5 issue2-r1 的 5 个对抗探针副本（与原始 reviewer scratch 的差异见 §6；当前 sha256 `d93ccd620366a41d1e3d3781de81cdc05af55e8e15c32598f618725aeb169bed`） |
| `experiments/p0/p0-container-verify.sh` | 宿主入口：跑宿主基线、构建镜像、按参数执行模式（缺省 overlay / tmpfs / bind / mutation；r2 支持 `overlay` 单模式与 `P0_CONTAINER_OUT` 归档目录），汇总包含争用风暴结果 |

复现命令：

```bash
bash experiments/p0/p0-container-verify.sh

# r2：只跑 overlay 模式，带新探针归档到独立目录
P0_CONTAINER_OUT="$PWD/experiments/p0/results/container-r5-r2" \
  bash experiments/p0/p0-container-verify.sh overlay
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
| 容器 overlayfs（首轮 `container-r5`） | **39 passed, 0 failed, 1 ignored**（22 lib + 5 i2probes + 10 protocol + 2 doctest） | **5 passed, 0 failed** |
| 容器 tmpfs（首轮 `container-r5`） | **39 passed, 0 failed, 1 ignored**（22 + 5 + 10 + 2） | **5 passed, 0 failed** |
| 容器 bind（fakeowner，首轮 `container-r5`） | **19 passed, 3 failed, 1 ignored**（controller lib 失败后 workspace 中止，protocol/doctest 未运行） | **5 passed, 0 failed** |
| 容器 overlayfs（r2 复核 `container-r5-r2`，含新探针） | **39 passed, 0 failed, 1 ignored** | **5 passed, 0 failed** |

> **限定（F3，必须与上表一起读）**：上表所有“39 passed / 1 ignored”与 tmpfs 全绿均为 2026-12-19 当轮运行事实，**不是可稳定复现的安全基线**。审核 6-r1 在同机同镜像复跑时 tmpfs 出现 1 条失败（`external_lock_deletion_...`，Conflict）；r2 复核进一步确认：tmpfs 上并行 controller lib 测试可稳定复现 reopen-after-drop 失败，且失败与 `lock_is_released_when_the_holder_is_killed` 的子进程派生窗口高度相关（详见 §4 发现 3、§6.5）。后续读者不得将该环境的全绿归档当作 flock 语义安全基线。

5 个探针均通过（overlay / tmpfs 在 workspace 与单独运行中各 5/5；bind 的 workspace 在 controller lib 阶段失败，随后单独运行 5/5；r2 overlay 同样 5/5）：

1. `probe1_rejected_persist_semantics`（被拒持久化语义）
2. `probe2_latched_holder_drop_is_harmless`（闩锁持有者 drop）
3. `probe3_lock_record_kind_semantics`（锁记录 kind 语义）
4. `probe4_residual_window_stress`（残余窗口 400 轮压力）
5. `probe5_open_time_replacement_detection`（同路径 inode 替换检测）

bind 模式失败的 3 条（均为并发 / flock 互斥断言，非超时或环境噪声）：

- `tests::concurrent_second_instance_gets_conflict_and_confirmed_writes_survive`：`two controllers own the same directory`
- `tests::lock_is_released_when_the_holder_is_killed`：`assertion failed: matches!(fixture.try_open(), Err(ControllerError::Conflict { existing }) if existing == held)`
- `tests::probe13_concurrent_acquire_never_yields_two_live_owners`：`two instances held the directory at the same time (left: 2, right: 1)`

原始输出归档：`experiments/p0/results/container-r5/{host-cargo-test-workspace,overlay/,tmpfs/,bind/,mutation/}` 与 `summary.txt`；r2 overlay 复核输出归档：`experiments/p0/results/container-r5-r2/`（含新的 `overlay/fs-semantics.txt`、`summary.txt` 与 `storm-probe-validation.txt`）。

## 4. 文件系统语义对照（实测）

数据来自 `experiments/p0/results/container-r5/<mode>/fs-semantics.txt`（同一 Python 探针在三种文件系统上运行）及 r2 `container-r5-r2/overlay/fs-semantics.txt`：

| 语义 | overlayfs | tmpfs | bind（fakeowner） |
|---|---|---|---|
| fstype | `overlayfs` | `tmpfs` | `findmnt` 为 `fakeowner`；`stat -f` 报 `UNKNOWN (0x6a656a63)` |
| dev | 65 | 86 | 50 |
| fd 仍打开时 unlink+重建是否复用 inode | 否 | 否 | 否 |
| close 后 unlink+重建是否复用 inode | **是** | 否 | 否 |
| mtime 纳秒分辨率（~1ms 间隔 5 次写入） | 5 个值互异（差值 ~1.1–1.4ms） | 5 个值互异（~1.2–1.4ms） | 5 个值互异（~3.9–7.4ms） |
| 大小写不敏感 | 否 | 否 | **是** |
| 同进程双重 open + flock 互斥 | 是 | 是 | 是 |
| orphan 持锁时新 inode 路径可独立加锁（per-inode） | 是 | 是 | 是 |
| 跨进程 flock：**持锁者新建文件**后另一进程尝试 `LOCK_EX\|LOCK_NB` | `blocked errno=11` | `blocked errno=11` | **`acquired`** |
| 跨进程 flock：文件预先创建、持锁者打开已有文件 | `blocked errno=11` | `blocked errno=11` | `blocked errno=11` |
| 硬链接同 dev+ino | 是 | 是 | 是 |
| rename 覆盖 | 是 | 是 | 是 |
| chmod 0600 生效 | `0o600` | `0o600` | `0o600` |
| 目录 fsync | 是 | 是 | 是 |
| flock 争用风暴（16 线程失败尝试风暴 + 持有者 close→relock，1200 轮） | r2 overlay：`spurious=0`、`legit_winner=807`、`worker_fails=161298`、`selfcheck=passed` | 未在 r2 用新探针重跑（首轮旧探针无此项） | 未在 r2 用新探针重跑 |

### 发现 1：overlayfs / tmpfs 的基本 FS 语义符合 POSIX 预期（不等于 flock 在并发下可靠）

- 控制器锁依赖的 `same_file`（持有 fd 与路径 dev+ino 比对）成立；fd 打开期间 inode 不被复用（overlayfs close 后复用 inode，不影响持锁期间比较）。
- 单持有者/单对跨进程场景下 flock 互斥正常；首轮 39 项测试与 5 个探针在该轮通过。
- 该结论**仅限基本 FS 语义**；并发争用风暴与 fork/exec 子进程派生下的 flock 行为见发现 3，不能由本组单对探针推出“flock 在 linuxkit 上可靠”。

### 发现 2：Docker Desktop macOS bind mount（`fakeowner`）的 flock 异常

- 跨进程场景下，若**持锁进程自己新建**锁文件（`O_CREAT|O_EXCL` 或 `O_CREAT|O_TRUNC`）并成功 `flock(LOCK_EX|LOCK_NB)`，另一进程打开同一路径后 `flock(LOCK_EX|LOCK_NB)` 仍返回成功（探针 `flock_xproc_holder_created=acquired`）；两者看到相同 dev+ino 与相同文件内容。此前 strace 也确认双方 `flock(3, LOCK_EX|LOCK_NB)=0` 均成功。
- 若文件由父进程预先创建、子进程打开已有文件再加锁，则父进程正常被拒（`blocked errno=11`）；同一进程内两次 open 也正常互斥。异常限定在「新创建路径 + 跨进程」。
- 该差异使控制器 `open` 时 `flock` 互斥失效：两个实例可同时成功取锁，直接违反 AGENTS 不变式 #8。3 条测试失败是确定性的根因表现，不是 flake；修复不在本轮范围（禁止改产品代码），按跨 FS 差异如实记录。
- 边界说明：这是 **Docker Desktop 的宿主 bind mount 层（fakeowner）** 的行为；真实 Linux 主机部署不存在该层。但不能把容器原生 overlayfs/tmpfs 当作 flock 语义可信环境——同一 linuxkit 内核上的并发异常见发现 3。**当前 Docker Desktop macOS 环境（bind / overlayfs / tmpfs）均不作为 flock 语义可信基线；可信环境 = mainline 内核真实 Linux 主机（待补测，§7.1）。**

### 发现 3（F1，审核 6-r1 报告；r2 复核与再定位）：linuxkit `7.0.14-linuxkit` flock 假性 EWOULDBLOCK 记录与“全绿”不可复现

**审核 6-r1 报告的事实与结论：**

- 环境：Docker Desktop macOS arm64，Linux `7.0.14-linuxkit` aarch64，Debian bookworm 容器，镜像同 §1。
- 复跑现象：同机同镜像 tmpfs 模式复跑出现失败（`external_lock_deletion_...`，`Conflict`）；审核者在一次性容器 scratch 副本中多轮循环复现，8 轮中 5 轮失败，且每轮失败测试不同（`external_lock_deletion` / `audit_log_is_capped` / `one_active_migration` / `concurrent_second_instance` / `probe2` 等）。所有失败均为 **reopen-after-drop** 场景下 `acquire_owner` 走 `FlockOutcome::HeldByOther`（`flock(LOCK_EX|LOCK_NB)` 返回真实 `EWOULDBLOCK`），fd 与 path 指向同一 inode，文件记录是本进程前一个实例的。
- 审核者定位的最小复现器（纯 Python，无产品代码，约 20 行；按其审核描述转录如下）：

```python
# 同一文件：持有者持 flock；另 16 线程并发 open→flock(失败 EWOULDBLOCK)→close
# 持有者 close→reopen→flock(LOCK_EX|LOCK_NB) → 假性 EWOULDBLOCK (errno 11)
import errno, fcntl, os, threading

p = "/tmp/flock-storm.lock"
fd = os.open(p, os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
stop = False

def loser():
    while not stop:
        f = os.open(p, os.O_RDWR)
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            if e.errno != errno.EWOULDBLOCK:
                print("unexpected", e.errno)
        os.close(f)

ts = [threading.Thread(target=loser) for _ in range(16)]
for t in ts:
    t.start()
for _ in range(1200):
    os.close(fd)
    fd = os.open(p, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        if e.errno == errno.EWOULDBLOCK:
            print("spurious", e.errno)
stop = True
for t in ts:
    t.join()
```

- 审核变量隔离（审核者数据）：hammer-only（16 线程 loser 风暴，无 churn）3 异常 / 4 轮；churn-only（create/unlink 风暴）0 异常 / 300 轮；tmpfs hammer+churn 3/3；**overlayfs hammer+churn 3/3**（即非 tmpfs 特有）；简单 close→relock（无并发争用）2.4 万次零异常。审核认为触发条件是**同一 inode 上并发失败 flock 尝试风暴**，probe13 类 16 线程 × 1200 轮 loser 风暴即满足。
- 方向性：审核评估为**假阳性 Conflict（可用性问题）**，而非双写者（完整性问题）——产品代码在 kernel 报 `HeldByOther` 时拒绝接管是正确行为；但同一内核是否也存在**反向异常（锁未释放却被报已释放 / 两实例同时持锁）未被验证，不能排除**。本记录如实保留该未验证项。
- 受影响面：审核证据显示 overlayfs 与 tmpfs 均受影响（共享 linuxkit 内核）；因此原 docs 中“Linux 原生文件系统（overlayfs、tmpfs）验证通过”与“使用 Linux 原生文件系统 / 命名卷”的部署指引在 Docker Desktop macOS 环境不成立。
- 表述修正（F3）：首轮归档 tmpfs / overlay 的“39 passed / 1 ignored 全绿”只是**当轮运行事实**，不能作为稳定结论；本文件 §3 已加限定，§7 已修订。

**r2 复核补充（严格探针与再定位实验，供下轮/主机关联）：**

- r2 用带**合法胜者审计 + 静默核实 + 独立 probe fd**的严格探针（§6.4）重跑同型 hammer-only 场景（16 线程失败尝试风暴 + 持有者 close→relock，1200 轮）：在 overlayfs（归档 `container-r5-r2/overlay/fs-semantics.txt`，`spurious=0`、`legit_winner=807`、`worker_fails=161298`）、tmpfs 与原生 macOS APFS（原型各轮 `spurious=0`，见 `storm-probe-validation.txt`）均未观察到“零胜者且锁空闲却返回 EWOULDBLOCK”的假性失败。
- **审核者的 20 行复现器未区分合法争用**：在持有者 close→reopen 的间隙，16 个 loser 线程之一可能合法抢先获得 flock，随后持有者的 `LOCK_EX|LOCK_NB` 返回 EWOULDBLOCK 是正常争用，不是假性失败。r2 在原生 macOS APFS 上运行同类无胜者计数的朴素写法也出现大量持有者“失败”（其中伴随 worker 成功加锁），证明仅统计持有者失败数会把合法争用误判为内核异常。严格探针要求：持有者每轮开始确实持锁；释放窗口内任何 worker 获得计数即判合法争用；仅在停止风暴并 join 后仍零获得、且独立 fd 可加锁时才记为 spurious。
- **r2 在 tmpfs 上复跑并行 `cargo test -p evoremote-controller --lib --test-threads=16` 仍失败**（fresh TMPDIR，多轮；该诊断实验在临时目录运行，未并入 `container-r5-r2` 的 verify 归档），但失败与审核者归因不同：`--test-threads=1` 0/20；`--test-threads=4` 1/20；`--test-threads=8` 4/20；`--test-threads=16` 11/20；而 `--test-threads=16 --skip lock_is_released_when_the_holder_is_killed` **0/15**，`--skip probe13` 仍 3/15（失败的是 `failed_persist`、`audit_log_is_capped`、`concurrent_second_instance`、`external_lock_deletion`、`rejected_creates` 等 reopen-after-drop，且同一轮多个测试同时失败、`existing` 记录均属各自同一进程前一实例）。失败集中在 `lock_is_released_when_the_holder_is_killed` 派生 `owner_lock_holder_helper` 子进程的时间窗口。
- **机制线索**：`std::process::Command` 派生子进程时在 fork/clone 到 exec 之间，子进程会复制父进程（含其他测试线程）的全部打开 fd；`O_CLOEXEC` 只在 exec 时关闭，**fork 后 exec 前的窗口内子进程仍持有各测试锁 fd 的副本**。若其他测试线程恰在此时 `drop(controller)` 并立刻 `Fixture::open()`，父进程关闭自己的 fd 后，子进程继承的副本仍使 flock 保持，reopen 得到 EWOULDBLOCK；子进程 exec 后继承 fd 关闭，锁即释放（实测子进程 exec 后 `/proc/<pid>/fd` 仅剩自身 fd 3 `owner.lock`）。r2 用一个独立的 C `fork` 复现器（子进程不 exec，继承父线程锁 fd）也在 macOS/Linux 均复现同型失败；跳过该 spawn 测试后 tmpfs 失败消失。
- 因此本轮**未把 F1 的内核级假性 EWOULDBLOCK 结论当作已证实事实**：在严格探针下纯线程争用风暴未复现审核者所述异常，并行套件失败已定位到与派生子进程窗口强相关；但**不排除 linuxkit 内核在更深争用/其他路径存在真实缺陷**，也**未验证反向异常**。真实 mainline 内核 Linux 主机复跑与内核侧细粒度证据列为显式待办（§7.1）。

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
4. **争用风暴探针（F2）与验证**：`p0-container-inner.sh` 的 `fs-semantics` Python 探针新增 hammer-only 争用风暴检查（16 worker 线程并发 `open→flock(LOCK_EX|LOCK_NB) 失败→close`，持有者 1200 轮 `close→reopen→flock`）。为防止合法争用造成误报，探针强制：
   - 持有者每轮开始持锁（失败后先重取锁再进入下一轮，`flock_storm_reacquire_fail` 记录重取失败次数）；
   - 持有者失败时先看 worker 获得计数是否变化（`legit_immediate`）；若为零则停止风暴并 `join` 后复查（`legit_join`）；仍为零才用独立 probe fd 检查锁是否真实空闲（`probe_held`）；仅“零获得 + 锁空闲”计为 `spurious`；
   - 输出 `flock_storm_selfcheck`（合成合法胜者/join 竞态/probe 持锁/spurious 分支断言）、`flock_storm_workers/iters/holder_ok/holder_fail/legit_winner/spurious/probe_held/worker_fails/worker_acq/worker_err/reacquire_fail/other/ok`，并由 `p0-container-verify.sh` 汇总进 `summary.txt` 与 `fs-semantics.txt`。
   - r2 overlay 完整归档结果：`flock_storm_ok=yes`、`spurious=0`、`legit_winner=807`、`holder_ok=393`、`holder_fail=807`、`worker_fails=161298`、`worker_acq=16338`、`worker_err=0`、`selfcheck=passed`（`experiments/p0/results/container-r5-r2/`）。
   - 无假阳性验证（本环境可做部分）：原生 macOS APFS 运行抽取探针 2 轮，`flock_storm_ok=yes`、`spurious=0`、`selfcheck=passed`；另将 `storm_verdict` 的合法胜者判定分支变异删除（模拟不计胜者的朴素探针），`selfcheck=FAILED`、`flock_storm_ok=no`（`container-r5-r2/storm-probe-validation.txt`）。**mainline 内核真实 Linux 主机上的阴性/阳性对照无法在本环境完成**，见 §7.1。
5. **F1 复核与并行套件失败再定位**：见 §4 发现 3 的 r2 复核补充；已如实记录审核结论与本轮未复现/再定位结果，未改产品代码。
6. **归档范围**：首轮 `container-r5/` 归档保持不变；r2 只重跑 overlay 单模式并归档到 `container-r5-r2/`（含 `environment.txt`、`image.txt`、`docker-build.txt`、`host-cargo-test-workspace.txt`、`overlay/`、`summary.txt`、`storm-probe-validation.txt`）。tmpfs/bind/mutation 的 r2 结果未重跑，不作新声明。

## 7. 结论与边界

- **可信 flock 语义环境 = mainline 内核的真实 Linux 主机（待补测确认，§7.1）**。当前环境为 Docker Desktop 29.9.2 macOS arm64（linuxkit `7.0.14-linuxkit` aarch64），其容器原生 overlayfs/tmpfs 与宿主 bind mount 共享同一 linuxkit 内核，均不作为 flock 语义可信基线。
- Docker Desktop macOS 宿主 bind mount（`fakeowner`）：大小写不敏感，且跨进程新建文件后的 flock 互斥失效（3 条并发/锁测试确定性失败），直接破坏单写者不变式；不可部署控制器状态目录。
- Docker Desktop macOS 容器原生文件系统（overlayfs、tmpfs）：基本 FS 语义符合 POSIX 预期，但审核 6-r1 报告了假性 EWOULDBLOCK（F1），且首轮 39 passed / 1 ignored 不可稳定复现（§3、§4 发现 3）；r2 严格风暴探针未复现纯线程争用的假性失败，并行套件失败与 `lock_is_released_when_the_holder_is_killed` 派生子进程窗口强相关（fork 后 exec 前继承锁 fd 的副本），但内核侧问题仍未完全排除。无论按审核结论还是按保守部署原则，均不能根据本环境归档声称“Linux 原生 FS 通过”。
- 变异验证有效（产品逻辑）：去掉 persist 前 recheck 或去掉 `needs_review` 闩锁，定向回归 3 条与探针均失败；恢复后全绿（§5）。
- 探针强度已补：`fs-semantics` 含非误报设计的争用风暴检查，验证方式与限制见 §6.4；真实 mainline 主机上还需复跑确认。
- 残余边界（沿用 docs/08）：recheck→rename 仍非原子（probe4 400 轮通过只说明未命中，不证明窗口不存在）；flock 仅同机有效，不是跨主机 fencing；未在非 Unix 平台实跑。另：审核 F1 的反向异常（锁实际未释放却报告可获取 / 双写者）未验证，需在 mainline 主机专项验证。
- 资源与调用：容器内未调用任何 LLM/agent（0 次，限额 30）；本任务 LLM 调用总计 0 次。

### 7.1 显式待办（待环境，本环境不可做）

- [ ] **真实 Linux 主机（mainline 内核）复跑**：在该主机完整运行 `experiments/p0/p0-container-verify.sh`（overlay/tmpfs/bind/mutation 全模式，或按实际部署文件系统）及新的 `fs-semantics` 争用风暴探针，留存环境、结果与阴性/阳性对照后，再归档“Linux 原生文件系统通过”的结论。本环境（Docker Desktop macOS / linuxkit）不具备 mainline 内核，无法完成该项；与 EvoRemote issue #2 的残余窗口同属“待环境/待主机制确认”项，不伪造结论。
- [x] 在 mainline 主机上专项验证审核 F1 的反向异常（是否存在两实例同时持锁/双写者）——**已在第 9 轮关闭**（docs/13：Mars 原生 mainline 6.8.0-149/ext4，反向异常专项探针 storm 400 轮 + 持有者存活抢占 300 次 + inode 复用 200 轮全部 0 异常；产品级植入缺陷阳性对照成立，见 `results/mars-r9/`；EvoRemote#9 闭环）。并行测试中 `lock_is_released_when_the_holder_is_killed` 派生子进程窗口已在 docs/09 §4 定位为 fork-不-exec 继承窗口（测试隔离问题，非产品缺陷），i2 探针与 docs/12 全量回归均在该定位下全绿；产品层锁保护评估不在零产品改动边界内，如需另开任务。

## 8. 复现

```bash
# 完整验证（宿主基线 + 镜像构建 + overlay/tmpfs/bind + mutation）
bash experiments/p0/p0-container-verify.sh

# r2：带新探针的 overlay 复核（独立归档目录）
P0_CONTAINER_OUT="$PWD/experiments/p0/results/container-r5-r2" \
  bash experiments/p0/p0-container-verify.sh overlay

# 结果目录
ls experiments/p0/results/container-r5/
ls experiments/p0/results/container-r5-r2/
```
