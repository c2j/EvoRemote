# owner.lock 外部删除边界与 persist 前 same_file 复核（issue #2）

- 日期：2026-12-19。来源：issue #2（<https://github.com/c2j/EvoRemote/issues/2>，evoremote-1-r4 外部审核不阻塞项转正）+ PR#1 逐行对照报告标注的两处 eb-kernel 侧关注。
- 范围：`crates/evoremote-controller/src/lib.rs`（persist 前锁复核、needs-review 闩锁、3 条回归探针）+ 本文件。**未改 `crates/evoremote-protocol` 语义。**
- 结论：外部删除或替换 `owner.lock` 之后，存活的锁持有者**停止写入并进入待核查**，不再静默覆盖新实例的已确认写入。

## 1. 边界：flock 保护句柄，不保护路径名

`flock(LOCK_EX)` 绑定的是**描述符背后的 inode**，与路径名无关。因此：

1. 持有者 A 存活并持有 `owner.lock` 的 flock；
2. 外部执行 `rm owner.lock`（攻击或运维事故，控制器自身不会做——见 `OwnerGuard::drop`：flock 持有者绝不 unlink 被锁文件）；
3. 新实例 B 在同一路径 `create_new` 出**新 inode**并成功 flock；
4. 此时 A 与 B 都认为自己拥有该目录：A 的 flock 锁的是已无路径指向的孤儿 inode，B 的 flock 锁的是新文件。

issue #2 的探针实证：存活持有者运行期间外部 `rm owner.lock`，新实例取锁后，陈旧持有者的状态写入**静默覆盖**了新实例的已确认写入（实测 `next_sequence=2`，应为 3）。

这是外部攻击/事故面，不是控制器可触发的路径；`open` 时的 `same_file` 复核（r3）只覆盖「取锁瞬间路径已被换掉」，不覆盖「取锁之后被换掉」。

## 2. 修复

| 位置 | 行为 |
|---|---|
| `OwnerGuard::still_owns_path` | flock 路径：`fstat` 持有句柄与路径上 `owner.lock` 的 `dev`+`ino` 比对；pre-flock 回退路径：路径上的记录仍等于自身 `OwnerInfo` |
| `Controller::commit_state` | 每次持久化入口复核；不一致则**不写任何字节（含 `state.tmp`）**，返回 `ControllerError::OwnerLockReplaced`（code `owner_lock_replaced`） |
| `persist` | 在 `rename` 前再复核一次，把窗口压到 rename 系统调用本身 |
| `Controller::needs_review` | 闩锁：一旦置位即拒绝一切写入；恢复方式只有 drop 后重新 `open`（重新取锁） |

NeedsReview 语义落在**控制器级闩锁**，不是 `MigrationPhase::NeedsReview`：锁已失效时控制器不能写任何状态（包括审计行），因此无法把迁移置为 `NeedsReview`——闩锁本身就是那个待核查状态。

## 3. 不变式

- 任何时刻至多一个实例持锁可写。
- 外部删除/替换 `owner.lock` 后，系统进入「停止写入 + 待核查」状态，**不产生静默覆盖**：陈旧持有者的每次写入都返回显式错误，磁盘上保持新实例的状态。

## 4. 残余窗口（如实）

- 复核与 `rename` 不是原子的：外部 unlink 若恰好落在两者之间，该次写入仍可能落地；下一次写入必然被拒并闩锁。
- 仅同机有效：`flock` 不是跨主机 fencing（沿用 r3 的既有边界）。
- pre-flock 回退路径以「路径上的记录仍等于自身」为证据，弱于 inode 比对。
- 未在非 Unix 平台实跑（`flock` 不可用时走 legacy 分支）。

## 5. 回归测试（含变异验证）

| 测试 | 断言 |
|---|---|
| `external_lock_deletion_stops_the_stale_holder_and_keeps_the_new_owners_writes` | 外部 `rm` 后陈旧持有者返回 `OwnerLockReplaced` 且 `needs_review()`；新实例接管并确认写入后，陈旧持有者的 create / profile / transition 全部被拒；磁盘状态与新实例内存状态**逐字段相等**，`next_sequence == 3`（探针实测的丢失值是 2） |
| `an_external_lock_replacement_is_detected_like_a_deletion` | 路径被换成**另一 inode**（同名）同样被拒，磁盘状态不变 |
| `a_lost_lock_stays_lost_even_when_the_original_inode_returns` | 闩锁：把原 inode 硬链接回路径（`same_file` 再次成立）后仍被拒，磁盘状态不变 |

变异验证（AGENTS.md 第 4、8 条）：

- 变异 1 —— `still_owns_path` 恒返回 `true`（等价于修复前）：3 条新探针**全部 FAIL**，其余 19 条 PASS。
- 变异 2 —— 保留检测、去掉闩锁：3 条**全部 FAIL**；其中第三条失败在「原 inode 放回之后的重试」上，证明挡住写入的是闩锁而非 `same_file`。
- 恢复实现后：`cargo test --workspace` 全绿（controller 22 项、protocol 10 项、doc-test 2 项）。

## 6. 与 eb-kernel 的关系（背景引用，未逐行对照）

- 引用 EvoBuddy `docs/design/kernel-phase1.md` §13.7（跨入口审计：被拒的调用与被允许的调用在日志里对称可见）与 §13.8（persist-first；未知状态置 `NeedsReview`）作为语义背景。
- **本轮未对 eb-kernel 做逐行对照，也未修改 EvoBuddy 仓库**（AGENTS.md 第 17 条：对照范围须如实标注）。issue #2 提到的「与 #55 eb-kernel `owner.rs` 同类残余窗口统一加固」仍留在 EvoBuddy backlog。

## 7. 复现

```bash
cargo test --workspace
cargo test -p evoremote-controller external_lock   # 三条新探针
```
