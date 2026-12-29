# E7-hardening 回迁硬化实施与验收记录（故障组合 / 压力 / 多任务规模化）

- 日期：2026-12-25
- 分支：`c2j/e7-hardening-devin`（基线 `8f11584`，`origin/main`，含 PR#15 E2、PR#17 E3、PR#19 E6-min、PR#21 M1 实跑；工作树本地提交，不 push）。
- 范围：docs/14 rev 3.2 的 E7-hardening/M3。fence 语义的首次验证已前移 E7-min/M1，本档只做更广故障组合、压力与多任务规模化，不改 fence 判定。
- 边界：未修改 EvoBuddy；未改 `evoremote-protocol` 线类型；未改 Controller 执行权事务与状态表（`execution.rs` 未动）；未改 `admit_*` fence 判定。前序 worker 的在途改动基于落后 `origin/main` 的 `e8a3d52`，测试文件无法直接套用，源码三路合并后接到本基线，并补了可观测调度与三方冲突回归。
- 测试基线（本轮变更前，`cargo test --workspace --offline -- --list` 对 `8f11584`）：**165 项**（实跑 **164 passed / 0 failed / 1 ignored**）。唯一 ignored 是既有 `owner_lock_holder_helper`，由 `lock_is_released_when_the_holder_is_killed` 拉起，本轮未动。
- 修复后本机 macOS 全量：`cargo test --workspace --no-fail-fast` 退出码 0，**187 passed / 0 failed / 1 ignored**（较基线 +23，只增不减；新增锁生命周期确定性回归测试与 workspace 路径规范化拒绝回归测试）。

## 1. 代码交付与职责

| 文件 | 变更 | 内容 |
|---|---|---|
| `crates/evoremote-controller/src/handback_coordinator.rs` | 新增 | 多任务回迁批调度 `execute_handback_batch`。调度前校验反向包、从权威 migration/task 视图推导本地执行权、拒绝未提交/身份不符/旧 ownership。严格优先级、非抢占；并发数、在途字节、在途条目三重预算；单 job 超预算以 `resource_budget_exceeded` 在派发前拒绝。每 job 持 task 与 workspace 两把 `flock`，写入按任务隔离的 baseline 与 ownership。含 `..`/`.` 组件的 workspace 在调度前以 `handback_malformed` 拒绝（fail-closed，不建目录、不取锁、不落 ownership、不派发）；未采用词法折叠 `..`，因为符号链接祖先下词法消解与真实解析可能不一致。`workspace_lock_key` 对规范路径按已存在前缀 canonicalize 加缺失尾段拼接，保持跨创建与符号链接祖先稳定。 |
| `crates/evoremote-controller/src/handback.rs` | 扩展 | 按任务 ownership 存储（`reverse-handback/ownership/task-<sha256>.json`）与列举；`acquire_lock` 用 `flock(LOCK_EX \| LOCK_NB)`，锁文件不 unlink，进程死亡由内核释放。 |
| `crates/evoremote-controller/src/reverse.rs` | 扩展 | 按任务 baseline 存储；`restore_verified_bundle` 让已校验的反向包复用既有三方冲突规则，调度器在派发前完成校验。 |
| `crates/evoremote-controller/src/lib.rs` | +1 行 | 导出 `pub mod handback_coordinator;`。 |
| `crates/evoremote-controller/tests/e2_controller.rs` | 追加 | 故障组合 4 项、压力 3 项、多任务规模化 1 项。既有测试未改语义。 |

`HandbackJob.on_dispatched` 只供测试在持锁后挡住 worker，生产调用传 `None`。

## 2. 故障组合矩阵

每行都走真实 Controller daemon 的反向迁移，再把权威视图交给本地回迁。证据由测试在 `E7_EVIDENCE_DIR` 写出（本轮落在 `target/e7-evidence/`，不入库）。

| 行 | 测试 | 结果 |
|---|---|---|
| A commit/abort × 回迁，source-release 之前 | `e7_fault_commit_abort_race_x_handback` 4 轮 | commit `409 not_committable`，abort `200 aborted` 且审计 `applied`，回迁 `handback_not_committed`，工作区未创建，ownership 未落盘 |
| B commit/abort × 回迁，source-release 之后 | 同上 4 轮 | commit `200` epoch 3，abort `409 not_abortable` 且审计 `rejected:not_abortable`，回迁干净恢复，旧 epoch dispatch/event `409 epoch_fenced` |
| C 节点失联 × 回迁 | `e7_fault_node_loss_x_handback` | 租约到期后 dispatch `423 runner_frozen`；ready 与 source_released 两段回迁都是 `handback_not_committed` 且无写入；失联期间 reverse commit 成功，回迁后本地 epoch 3 可写，旧 dispatch/reconcile/claim `409 epoch_fenced` |
| D 权威持久化失败 × source-release | `e7_fault_persistence_failure_x_handback` | `503 persistence_failed`，重试 `503 service_blocked`，内存仍为 ready，回迁拒绝；修存储并重启后 commit 与回迁成功 |
| E 权威持久化失败 × reverse commit | 同上 | 内存仍为 source_released、owner 仍是远端、epoch 仍是 2，回迁拒绝；恢复后 commit 成功，重启后旧 epoch dispatch `409 epoch_fenced` |
| F 本地 baseline 持久化失败 × 回迁 | `e7_fault_local_persistence_failure_x_handback` | baseline 目录 0555 时返回 `io`，ownership 未声称、无 `.tmp` 残留；恢复权限后同一 job 重试成功，epoch 3，fence `[1,2]` |

## 3. 压力

| 项 | 测试 | 证据 |
|---|---|---|
| 高并发回迁 | `e7_stress_high_concurrency_handback_invariant` | 16 线程 × 8 轮 = 128 次同一 job。每轮至少 1 次成功，其余失败全部为 `handback_busy`；成功的 ownership 全等；最终锁文件仍在且无 `.tmp`。不保证每轮恰好 1 次成功：非阻塞 flock 下同一 job 的幂等回迁在持锁者释放后可被同轮其他线程再次成功执行，测试断言的是真实不变量（每轮 ≥1 次成功、成功 ownership 全等、无其他失败码）。单元测试另有 8 线程 × 400 轮的 flock 互斥探针 |
| 大批量产物 | `e7_stress_large_artifact_bundle_restore` | 512 文件 × 4096 字节 = 2,097,152 字节，逐文件内容与 hash 校验，baseline 512 项。条目上限改成 8 时 9 文件包在派发前 `bundle_invalid`，工作区不存在、baseline 不变 |
| 长时间任务回迁 | `e7_stress_long_running_task_handback` | 8 次 dispatch、120 个 progress 事件，序号连续。回迁后迟到事件 `409 epoch_fenced` 并审计；daemon 重启后 120 条仍在，旧凭据重放仍 `409 epoch_fenced` |

`coordinator_held_locks_block_conflicting_jobs_until_dispatch_completes` 用 `on_dispatched` 钩子把 job A 停在两把 flock 均已获取之后：阻塞期间同 task 不同 workspace 与不同 task 同 workspace 的 job 都必须以 `handback_busy` 被拒且不写工作区、不落 ownership；放行 A 后 A 成功，随后同一 job 的幂等重试与先前被拒的同 workspace job 均成功。该测试直接观测的是锁 guard 在 acquire 后跨 `on_dispatched` 钩子持有；钩子返回后的 restore/持久化段由 `run_job` 中 guard 局部变量的 RAII 作用域保证，并非该测试在 restore 期间直接观测。

`coordinator_rejects_non_canonical_workspace_components_before_dispatch` 断言含 `..`（`<root>/missing/../ws`）或前导 `.` 的 workspace 在调度前以 `handback_malformed` 拒绝：`dispatch_index`/`finish_index` 均 `None`、不派发、不建目录、不落 ownership、不创建锁。`coordinator_held_workspace_lock_refuses_parent_dir_alias_of_same_workspace` 断言 job A（`<root>/ws`）停在 `on_dispatched` 持锁期间，task-b 的 `<root>/missing/../ws` 别名同样以 `handback_malformed` 拒绝且不写工作区、不落 ownership，放行 A 后 A 干净恢复。

## 4. 多任务规模化

`e7_scale_multi_task_handback_priority_and_resource_contention`：6 个真实反向迁移，优先级 `[1,6,3,8,2,5]`，每 job 500 字节 / 2 条目，预算 `并发 3 / 1100 字节 / 20 条目`。

- 派发顺序 `mt-job-3, mt-job-1, mt-job-5, mt-job-2, mt-job-4, mt-job-0`，即优先级 8、6、5、3、2、1。
- `peak_concurrent=2`，`peak_inflight_bytes=1000`，`peak_inflight_entries=4`，`contention_waits=4`。两个 500 字节 job 占满 1100 字节预算，所以并发峰值是 2 而不是 3。
- 优先级 99 的 aborted 视图在派发前 `handback_not_committed`；1250 字节 job 在派发前 `resource_budget_exceeded`。两者工作区都不存在。
- 6 份 ownership 与 6 份 baseline 路径互不相同；本地写准入，旧远端写 `epoch_fenced`；锁文件 12 个（每任务 task + workspace），不 unlink。

`coordinator_priority_holds_the_budget_until_the_higher_job_releases` 用调度钩子把已派发 job 停住：预算 2 时先占住优先级 4 与 3，2 与 1 不启动；放一个名额后下一个是优先级 2，不是输入序最早的那个。

`coordinator_three_way_conflict_preserves_local_edits_and_applies_the_rest` 锚定既有三方规则：两边都改的文件保留本地并出冲突提示，只改本地的文件保留，远端新增文件写入，baseline 只推进已应用文件。

## 5. 变异（6 项，均红后恢复）

| 变异 | 改法 | 打红的测试 |
|---|---|---|
| M1 | `save_for_task` 改回写单一共享 baseline | `local_baseline_per_task_store_isolates_tasks_and_preserves_previous_on_failure`：`unwrap()` on `None` |
| M2 | `flock` 被他人持有时仍当获取成功 | `handback_locks_are_exclusive_stressed_and_never_unlinked`：`unwrap_err()` on `Ok(HandbackLock)` |
| M3 | 调度从严格优先级改成输入序 | `coordinator_dispatches_strict_priority_and_isolates_per_task_state`：left `["job-low","job-mid","job-high"]` |
| M4 | 未提交的反向视图也接受 | `handback_rejects_inconsistent_authoritative_views`：`unwrap_err()` on `Ok(LocalOwnership)` |
| M5 | `run_job` 获取两把 flock 后立即 drop（early-drop） | `coordinator_held_locks_block_conflicting_jobs_until_dispatch_completes`：`same-task job must fail while A holds the task guard`（仅 drop workspace 锁时在 `same-workspace job must fail while A holds the workspace guard` 变红） |
| M6 | `prepare_job` 移除 workspace 的 `..`/`.` 组件拒绝（`validate_workspace_path` 校验失效） | `coordinator_rejects_non_canonical_workspace_components_before_dispatch`：`non-canonical workspace job job-parent-alias must fail`；`coordinator_held_workspace_lock_refuses_parent_dir_alias_of_same_workspace`：`alias workspace job must fail while A holds the workspace guard` |

M1–M4 的测试名与失败断言已逐项与源码核对一致；M5、M6 在临时副本实跑（M5 同时 early-drop 两把锁，以及仅 early-drop workspace 锁；M6 禁用 `validate_workspace_path` 的 `..`/`.` 拒绝）均打红后恢复。源码中无 `MUTATION` 残留。

## 6. 未做与未改

- fence 判定（`admit_local_write` / `admit_remote_write` / `admit_remote_credential`、Controller `epoch_fenced`）未改语义，只作为回迁后的断言。
- Mars / 容器未重跑。本记录只声称本机 macOS `cargo test --workspace` 结果。
- 高并发回迁压力是 16×8 而不是锁探针的 16×1200：每轮都要过 daemon 视图、包校验与磁盘恢复，1200 轮不适合作为默认回归。锁互斥本体由 8×400 的单元探针与既有 16×1200 owner 探针覆盖。
