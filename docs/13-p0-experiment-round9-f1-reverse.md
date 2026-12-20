# P0 第 9 轮：F1 反向异常专项探针与闭环（Mars 原生 mainline，EvoRemote#9）

- 日期：2026-12-20。
- 基线：EvoRemote 本地 `main` HEAD `5edfbe1`（PR#1–#10 全部合入；Mars 侧以该树逐字节快照 `f597fac`（scratch git 初始化 commit，仅用于状态核对）运行）。本轮性质：**只做验证与归档，零产品代码改动**；仅新增本文、`experiments/p0/f1-reverse/`（探针源 + 驱动脚本）与 `experiments/p0/results/mars-r9/**`。运行期 scratch（`~/f1r9-repo` 快照、`.p0-r9/**`、`tests/f1_reverse_probes.rs` 副本、mutation 副本）全部删除，`git status` 干净，未 push。
- 前置：docs/09 §7.1 待办 2（F1 反向异常专项验证，round-5 起挂起）；docs/12 §9（round-8 明确"仅 probe13 形状覆盖"）；round-8 阳性对照先例 docs/12 §3.2/§4.2。
- 本轮定位：**关闭 docs/09 §7.1 待办 2**（EvoRemote#9）。目标方向 = 完整性一侧的反向异常：**持有者仍持内核 flock 时 `Controller::open` 返回成功**（双 owner / 双写者），或活持有者的写在新 owner 确认写之后仍落盘（陈旧覆写）。方法复用 round-8 阳性对照先例：先证明探针能抓住植入的反向缺陷（判定分支变异内置于探针 selfcheck + 产品级 `try_flock_exclusive` 变异外置阳性对照），再对真实实现跑压力形态（预期 0 异常 = 闭环证据）。

## 0. 判定表

| 子项 | 判定 | 证据 |
|---|---|---|
| 探针判定分支变异对照（内置 selfcheck：中性化异常分支的 `naive_verdict` 必须漏掉注入异常、真判定必须抓到） | 成立 | §2.1；`f1-reverse-real-run.txt`（`f1_probe_selfcheck ok`） |
| 产品级阳性对照（`try_flock_exclusive` 恒报 Acquired 的植入反向缺陷 → 风暴探针变红） | **成立**（`anomalies=10706 > 0`，exit 101，含 "Ok while held" 异常现场 5 条） | §3；`mutation-positive-control.txt`、`f1-reverse-mutation-run.txt` |
| 真实实现：风暴 + close→reopen 窗口（16 线程 × 400 轮持锁/释放轮换，worker 552 万次 Conflict、8968 次窗口合法胜出、10000 次 holder 侧独立 fd 复核） | **成立（anomalies=0、holder_lost=0）** | §2.1；`f1-reverse-real-run.txt` |
| 真实实现：持有者进程存活期抢占（子进程持锁，300 次 acquire 全部 Conflict 且记录结构相等——实现为反序列化 `OwnerInfo` 的 PartialEq 比较，非 raw-byte 比较；SIGKILL 后 reopen 恢复） | 成立（conflicts=300、anomalies=0） | §2.2；`f1-reverse-real-run.txt` |
| 真实实现：inode 复用窗口无双写者（200 轮外部 unlink + challenger 新 inode 确认写，A 全部被拒并闩锁，陈旧写 0 次落盘） | 成立（challenger_wins=200、陈旧覆写 0） | §2.3；`f1-reverse-real-run.txt` |
| 真实实现全套件（4 passed / 0 failed / 1 ignored helper，`--test-threads=1`） | 成立（exit 0，31.12s） | §2；`f1-reverse-real-run.txt` |
| 零产品改动核对（lib.rs sha256 前后一致；scratch 全删；git status 干净） | 成立 | §4；`zero-change-check.txt` |
| **docs/09 §7.1 待办 2** | **关闭**（本文件 + docs/09 勾销） | §5 |

## 1. 环境

| 项 | Mars（全部测试在此运行） |
|---|---|
| 主机 / 内核 | Ubuntu 22.04.5 LTS x86_64，12 核；**6.8.0-149-generic（mainline）**——与 round-8 A 线同机同内核 |
| 文件系统 | `/dev/nvme0n1p2` ext4（仓库与 TMPDIR 所在，`findmnt`/`df -T` 归档） |
| rustc / cargo | 1.97.1 / 1.97.1（rustup stable，与 round-8 宿主相同） |
| 执行方式 | 本机 worker 经 `ssh c2j@Mars` 非交互驱动；Mars 上仓库为本轮 rsync 快照（`~/f1r9-repo`，scratch git 仓库 `f597fac` 仅用于运行后 `git status` 核对），TMPDIR=`$REPO/.p0-r9/tmp`（ext4），`CARGO_TARGET_DIR=$REPO/.p0-r9/target` |
| 被测实现 | `crates/evoremote-controller`（head `5edfbe1` 树）的 flock owner-lock 路径（`acquire_owner`/`try_flock_exclusive`/`commit_state` persist 前置 recheck） |

## 2. 真实实现运行（原生 ext4）

探针 = `experiments/p0/f1-reverse/f1_reverse_probes.rs`（sha256 见 `probe-provenance.txt`，运行期以副本放入 `crates/evoremote-controller/tests/`，运行后删除；与 round-8 i2probes 同一 scratch 纪律）。运行命令：`cargo test -p evoremote-controller --test f1_reverse_probes -- --test-threads=1 --nocapture`。

### 2.1 风暴 + close→reopen 窗口（`f1_storm_close_reopen_no_acquire_success_while_held`）

结构：monitor 线程以真实 `Controller::open` 持目录 400 轮（每轮持锁期写一次 profile + 25 次独立原始 fd flock 复核"持有者确实持锁"，随后置位 false→drop 释放→立即重取）；16 个 worker 线程全程 hammer `Controller::open`。判定如实说明**两层关系**：storm 测试本体用内联计数分支直接判定（holding 期 Ok / `OwnerLockUnreadable` 计入 anomalies、窗口期 Ok 计入 legit_wins、probe fd flock 成功计入 holder_lost）；`reverse_verdict` 判定函数是同一套语义的纯函数化表达，由 `f1_probe_selfcheck` 调用（含 `naive_verdict` 判定分支变异对照）——两者语义逐条对应，storm 的内联分支即 reverse_verdict 各分支的运行时落地：

- **holding=true 期间任何一次 Ok = 反向异常（anomaly）**——此刻内核锁被 monitor 的 fd 确定性持有，Ok 即双 owner；
- 持锁期独立 probe fd 若能 flock 成功 = holder_lost（持有者信念被内核反驳，完整性信号）；
- 释放窗口内的 Ok = 合法争用胜出（legit_win，仅作探针强度证据，不计异常）；
- worker 收到 `OwnerLockUnreadable` = 锁记录被错误清除/不可读形态，计入异常（变异运行中该形态与"Ok while held"形态同时大量出现）。

结果（原始输出 `f1-reverse-real-run.txt`）：`rounds=400 threads=16 **anomalies=0** legit_wins=8968 worker_conflicts=5522203 **holder_lost=0** probe_holds=10000 monitor_reacquire_retries=268504`，4 passed / 0 failed / 1 ignored，exit 0，31.12s。探针强度证据齐全：窗口内 8968 次合法胜出证明释放窗口真实开放过；10000 次 holder 侧复核全部确认持锁；552 万次 Conflict 证明争用真实发生。

内置判定分支变异对照（`f1_probe_selfcheck`）：删除"holding 期 Ok 判异常"分支的 `naive_verdict` 对注入的异常事件返回 Clean（漏报），真判定返回 Anomaly——即"判定分支变异必被 selfcheck 抓住"的 round-8 式证据，内置于每次运行。

### 2.2 持有者进程存活期抢占（`f1_holder_survival_preempt_never_yields_success_while_alive`）

子进程（`f1_holder_reverse_helper`，独立测试二进制 exec，无 docs/09 §4 所述 fork-不-exec 继承窗口）持锁并写 ready 标记；主进程在确认子进程**仍存活**的每一步做 `Controller::open`，共 300 次：全部 `Conflict` 且 `existing` 与磁盘记录**结构相等**（实现：两侧各自反序列化为 `OwnerInfo` 后做 PartialEq 比较，未做 raw-byte 比较，如实注明；`conflicts=300 anomalies=0`）。随后 SIGKILL 子进程，reopen 成功并确认可写（可用性方向不受影响）。

### 2.3 inode 复用窗口无双写者（`f1_inode_reuse_window_never_produces_dual_writers`）

docs/09 §4 已知异常形态的反向：200 轮，A 持锁确认写后，hammer 线程 unlink `owner.lock`，challenger 线程立即在新 inode 上 open、certify 并确认两次写（create + transition）。完整性断言：challenger 确认写后 A 的任何写都必须被拒（`OwnerLockReplaced`）且 A 闩锁 `needs_review`；磁盘最终状态必须等于 challenger 的写（陈旧覆写 = 双写者异常，0 起）。结果 `rounds=200 challenger_wins=200`，全部轮通过。A 被拒路径经由 persist 前置 `still_owns_path()` recheck——该路径的判定分支已由 docs/09 §5 变异 A/B 在产品级证伪过（去掉 recheck 即红），本轮无需重复。

## 3. 产品级阳性对照（植入反向缺陷，scratch 副本）

对 scratch 副本（`rsync` 出的独立目录，非主仓库）做**一行产品变异**：`try_flock_exclusive` 的判定条件改为 `if true || unsafe { libc::flock(...) } == 0`——即无条件报 Acquired，等价于"内核锁检查被移除"的反向缺陷植入（变异前/后 sha256 见 `mutation-positive-control.txt`）。同一探针只跑风暴测试：

- 变异后：**exit 101，`anomalies=10706`**，且探针归档了 "Ok while held" 异常现场（`mutation-positive-control.txt` 内 5 条 owner 明细）——探针在植入缺陷下大量捕获"monitor 确证持锁而 acquire 成功"，判定分支被证明是 load-bearing 的；同轮 `legit_wins=6342 worker_conflicts=0 holder_lost=10000 probe_holds=0`（变异下持有侧复核 fd 也能 flock 成功，与缺陷语义一致，交叉印证变异确实生效）。
- 主仓库 `lib.rs` sha256 运行前后一致，变异目录与变异 target 全部删除（`zero-change-check.txt`）。

与 round-8 §3.2（探针 selfcheck 变异）、§4.2（容器产品变异）共同构成三级阳性对照：**探针判定逻辑变异（内置 selfcheck）→ 产品缺陷植入（本轮，原生 mainline）**。

## 4. 零产品改动核对

`zero-change-check.txt`：`lib.rs` sha256 运行前后一致（`ac390f4e…`，head `5edfbe1` 树的值；变异副本 sha256 `8fd7e5b5…` 仅存在于已删除的 scratch 目录）；`tests/f1_reverse_probes.rs` 副本已删（Mars scratch 仓库 `git status` 中的 `D tests/…` 与 `?? .p0-r9/` 即该 scratch 痕迹，归档留真）；Mars scratch 快照仓库（`~/f1r9-repo`，git `f597fac`，树内容 = 本地 `5edfbe1`）与 `.p0-r9/**` 运行后删除；本地仓 commit 范围 = 本文 + `experiments/p0/f1-reverse/` + `experiments/p0/results/mars-r9/**`，未 push。

## 5. 与既有记录的对照及闭环

| 判定项 | docs/09 §4（round-5，linuxkit） | docs/10/12（round-6/8，mainline） | 本轮 |
|---|---|---|---|
| 反向异常（锁未释放却报可获取 / 双 owner） | 未验证（§7.1 待办 2） | 仅 probe13 形状覆盖 | **专项探针 0 异常（ storm 400 轮 + 抢占 300 次 + inode 复用 200 轮）** |
| 阳性对照（探针有效性硬证据） | macOS selfcheck 变异 | mainline selfcheck 变异 + 容器产品变异 | **mainline 原生产品缺陷植入（try_flock 恒 Acquired → anomalies=10706）** |
| 假性 Conflict（可用性方向 F1 正向） | r2 严格探针未复现 | 原生 + 三容器模式 spurious=0 | 不在本轮范围（round-8 已闭合待办 1） |

**结论**：mainline 内核（Ubuntu 22.04.5 / 6.8.0-149 / ext4）上，EvoRemote controller 的 flock owner-lock 在本轮全部反向异常形态下保持完整性——持有者持锁期间无一次 acquire 成功（0/552 万次争用，worker_conflicts=5522203）、无一次持有者信念被内核反驳、inode 复用窗口无双写者。探针有效性由产品级植入缺陷阳性对照硬证。**docs/09 §7.1 待办 2 关闭**；EvoRemote#9（F1 反向异常专项）以本记录 + `results/mars-r9/` 闭环，**PR#11 merge 后自动关闭 issue #9**（PR body 含 `Closes #9`）。

## 6. LLM 调用用量披露（如实）

- 全部验证路径（cargo test、探针运行、变异阳性对照）**LLM/模型调用 0 次**；无模型参与任何判定。
- 执行本轮的 worker agent 本身是 LLM 会话（zhipuai coding plan，GLM 系列），属任务驱动机制、不在被验证系统内；会话 token 计数不可精确获得，如实披露为"验证路径 0 次；驱动会话 1 个（计数不可得）"。无计费 API 调用。

## 7. 边界与未验证项（如实）

- 过程问题（如实）：首次驱动因本机 ssh 超时被杀，但远端脚本实例存活并与第二次驱动**并发写同一结果目录**，导致首轮 `f1-reverse-real-run.txt` / `mutation-run.txt` 内容交错损坏（文件含重复段落，`grep` 报二进制）。发现后确认无独立判定价值，删除整个结果目录后以单实例重跑；本文件引用的全部数值与归档均来自重跑后的干净运行（`environment.txt` 时间戳 12:54:39 UTC 起算）。首轮运行中可见的中间数值（同为 4/0/1、anomalies=0）与最终结论一致，但不作为证据引用。
- 探针在变异运行中的失败路径：初版探针 monitor 对 `OwnerLockUnreadable` panic，变异轮以 monitor panic 形式变红而非 anomalies 计数。按"记录被错误清除即反向异常形态"的语义，探针修订为将该形态计入异常计数（worker 与 monitor 两侧一致），修订后阳性对照以 `anomalies=10706` 的判定分支路径变红。修订仅作用于探针 scratch 副本，产品代码零改动；修订版探针在真实实现上重跑仍 4/0/1 全绿（即本轮归档）。

- 本轮结论限：单主机（Mars）、单日、mainline 6.8.0-149、ext4 单盘、rustc 1.97.1；未测其他内核版本、非 ext4 原生盘、网络文件系统。flock 仍仅同机有效，不是跨主机 fencing（沿用 docs/08/09 边界）。
- 风暴轮的 monitor 重取为忙等重试（268504 次重试为窗口期合法争用所致），属探针自身行为，不计异常。
- inode 复用探针的 chal­lenger 确认写路径与 docs/09 probe4 同构；probe4 的 400 轮残窗应力（check→rename 非原子窗口）不在本轮重复，该窗口的"未证穷尽"边界沿用 docs/09 §7。
- macOS APFS 上同探针预演（同版本，本机）亦 4/4 通过（过程记录，不作为 mainline 证据；Mars 归档为正式证据）。
- 变异运行仅覆盖风暴测试（单个测试在植入缺陷下已产生 10706 起异常，足以证明探针不盲；全套件变异回归不增加信息量，未做，如实列出）。

## 8. 复现

```bash
# Mars 上（REPO 为 head 5edfbe1 树的快照；干净 checkout 亦适用，
# tests/ 目录不存在时驱动脚本内的 mkdir -p 会自行创建）
cp experiments/p0/f1-reverse/f1_reverse_probes.rs $REPO/crates/evoremote-controller/tests/
cd $REPO && cargo test -p evoremote-controller --test f1_reverse_probes -- --test-threads=1 --nocapture
rm $REPO/crates/evoremote-controller/tests/f1_reverse_probes.rs

# 完整驱动（含阳性对照与零改动核对；脚本含 mkdir -p "$(dirname "$TEST_COPY")"，
# 干净 checkout 上可直接运行）
OUT=~/f1r9-results REPO=~/f1r9-repo bash experiments/p0/f1-reverse/mars-r9-f1-reverse.sh
```

证据目录：`experiments/p0/results/mars-r9/`（`environment.txt`、`probe-provenance.txt`、`f1-reverse-real-run.txt`、`f1-reverse-mutation-run.txt`、`mutation-positive-control.txt`、`zero-change-check.txt`、`summary.txt`、`scripts/`）。
