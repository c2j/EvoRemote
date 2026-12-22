# E3 Runner 实施与验收记录（缺口 3）

- 日期：2026-12-22
- 分支：`c2j/e3-runner`（基线 `f80c70a`；工作树本地提交，不 push）。
- 范围：`docs/14-production-plan.md` §2 缺口 3——服务器端 Runner：Controller 交接后按持久状态恢复并真正继续执行（启动 ACP session、跑工具、产出结果），对齐 E2 执行权事务/fence/启动意图与 E4 spike 结论（文件/网络在途 unknown-effect、终端可等待/可终止与进程树停止证据）。
- 边界：Controller 侧只消费不修改；唯一 Controller 改动是 15-r2 明确允许的 recovery credential 不可达路径清理（`execution.rs`）及对应测试/文档；EvoPlugin-Spec 只读；无人值守审批语义（policy 随包/预授予/排队）不在本任务范围；EvoBuddy 未修改。
- 容器基线测试（17-r1 修复后）：`cargo test --workspace`（Docker `evoremote-rust:bookworm`，Linux）**128 passed / 0 failed / 1 ignored**（controller lib 55 passed + 1 ignored、`e2_controller` 23 passed、protocol 10 passed、runner 集成测试 38 passed、doc-tests 2 passed）。
- 本机宿主事实：见 §6.2（全量宿主复跑命中两个 Controller 侧既有竞态缺陷；17-r1 期间宿主 lifecycle 压力复跑另命中同一 macOS daemon `O_NONBLOCK` 缺陷；均已确认根因并报 Coordinator，未越界修改）。
- 17-r1 复审（PR #17 RequestChanges）修复：P1-1/P1-2、P2 四项、P3 两项与锁瞬态继承修复见 §3.6/§3.7/§8.1/§11；本轮只改 Runner 侧，Controller/protocol 相对 `2f02d26` 无改动。

## 1. 代码交付与职责

| 文件 | 内容 |
|---|---|
| `Cargo.toml` / `Cargo.lock` | workspace 加入 `crates/evoremote-runner`；17-r1 为 Runner 增加 `fault-injection` feature 与自引用 dev-dependency（仅测试启用故障注入，生产 lib 无 `arm_crash_after_apply`/`clear_fault` API）。 |
| `crates/evoremote-runner/src/runner.rs` | `Runner` 生命周期核心：`RunnerConfig`/`RunnerShared`、`StartAssignment`、`begin_attempt`（新建/恢复）、`begin_new`/`resume_existing`、`run_prompt`/`run_prompt_text`（17-r1：ACP 故障统一 Blocked + 在途 effect 未知）、`finish_attempt`（17-r1：停止边界→终止在途终端→确认请求/终端/agent 静止→no-symlink/no-writer/双快照校验）、`cancel_attempt`（17-r1：先边界后关停，有未知效果报 `ExitUnconfirmed`）、`export_reverse_bundle`、心跳/冻结租约/对账（17-r1：响应绑定校验）、权限模式与 loopback 强制配置、`AttemptStart::{Running,BlockedForReview,AlreadyCompleted}`。 |
| `crates/evoremote-runner/src/client.rs` | `ControllerClient`：Runner 控制通道 HTTP/1.1 环回客户端，Bearer runner credential；`register` 以 pairing token 换取 runner credential；heartbeat/reconcile/start claim+ack/dispatch/event/cancel-status/freeze-report/source-unfreeze；17-r1：所有网络入口强制 loopback，非环回需显式 `allow_non_loopback` opt-in；`ClientError` 暴露 HTTP status/code/transport 与冻结判定。 |
| `crates/evoremote-runner/src/state.rs` | `RunnerStore`：`flock(LOCK_EX \| LOCK_NB)` 单 writer owner lock（持锁不 unlink；17-r1：fork 后未 exec 子进程瞬态继承锁的 50ms 有界重试）、persist-first 候选克隆 + 0700 私有随机目录原子写/fsync/rename、attempt/effects/events/audits 持久化、全部运行期转换经 `transition_attempt` 并持久化拒绝审计、`UnknownRequiresReview`/`UnappliedAfterRestart` 恢复、本地冻结、恢复时进程树清理证据注入；17-r1：`enter_stop_boundary`（在途 Applying→UnknownRequiresReview、DispatchPending→Rejected、Finish 有未知/在途→Blocked）、事件/审计/状态 JSON 总量与深度上限。 |
| `crates/evoremote-runner/src/runtime.rs` | 独立于 `MigrationPhase` 的运行期状态集 `Running/WaitingApproval/Blocked/Stopping/Stopped` 与严格转换表 `check_transition`/`allows`/`allowed_next`。 |
| `crates/evoremote-runner/src/restore.rs` | 交接包恢复链：`validate_package_bytes` 校验、`needs_review` 拒绝、provider/workspace digest 绑定、artifact manifest 解析与重建、路径结构化改写、session 导入安全与 id 冲突拒绝、迁移后 session pack 持久化、`RestoreReport`。 |
| `crates/evoremote-runner/src/acp.rs` | ACP JSON-RPC 2.0 NDJSON 客户端（子进程 stdin/stdout）：`initialize`、`session/new`、`session/load`、`session/prompt`、`session/cancel`、`session/update`、`session/request_permission`，以及宿主方法 `fs/read_text_file`、`fs/write_text_file`、`terminal/create`/`output`/`wait_for_exit`/`kill`/`release`；17-r1：输入/输出单行、消息、JSON 深度、updates/notifications 总量与字节、stderr 上限。 |
| `crates/evoremote-runner/src/toolhost.rs` | `ToolHost`：ACP 工具请求处理与副作用闸门衔接、`PermissionMode::{FailClosed,AutoApprove,Deny}` 审批处置（17-r1：显式 `AcpPermissionOptionKind` 枚举，未知 kind 拒绝并审计，不用名称/子串匹配）、审批等待/解决状态转换与审计、`emit_event` 本地+Controller 回传、停止边界后拒绝新请求/新 terminal、终止全部终端并附停止证据、对应终端 effect 记 `UnknownRequiresReview`（agent kill/release 也记未知而非 Completed）。 |
| `crates/evoremote-runner/src/effects.rs` | `EffectGate`：本地冻结检查 → 持久化 dispatch intent → Controller dispatch accept → 持久化 Applying → 执行 → 持久化完成；fs 写入/网络请求；17-r1：`FaultTarget`/`FaultInjection`/`arm_crash_after_apply`/`clear_fault` 由 `fault-injection` feature gate（生产 lib 不导出）；控制器冻结响应锁存本地冻结。 |
| `crates/evoremote-runner/src/terminal.rs` | `TerminalManager`：`pre_exec` 中 `setpgid(0,0)`、输出上限、可等待退出/超时/`kill`、`killpg(SIGKILL)` + 进程表发现后代（含 `setsid` 逃逸）+ 逐 pid 兜底、`process_alive`（Linux zombie 处理）、`terminate_orphaned_tree`、`StopEvidence`。 |
| `crates/evoremote-runner/src/fsutil.rs` / `error.rs` / `lib.rs` | 时间/hash/私有文件辅助；错误分类；公开 API 与不变式文档。 |
| `crates/evoremote-runner/src/bin/fake_acp_agent.rs` | 测试用 ACP agent：支持 session/load、prompt、工具调用、权限请求、终端/文件工具与 session updates；17-r1 增加长时 terminal wait、丢失 stdout、prompt 错误、agent kill/release 终端、workspace symlink、权限 spoof/unknown kind、超长行/深层消息/update/notification flood 等探针场景。 |
| `crates/evoremote-runner/src/bin/process_tree_fixture.rs` | 进程树探针 fixture：派生同组子进程与 `setsid` 逃逸后代。 |
| `crates/evoremote-runner/src/bin/lock_probe.rs` | owner lock 并发/持有者死亡释放探针辅助。 |
| `crates/evoremote-runner/tests/*.rs` | 38 个 Runner 集成测试：`e2e.rs`(1)、`epoch_fence.rs`(1)、`freeze_reconcile.rs`(2)、`lifecycle.rs`(6)、`runtime_and_lock.rs`(6)、`runtime_faults.rs`(5)、`security_and_bounds.rs`(7)、`stop_boundary.rs`(4)、`terminal_tree.rs`(3)、`unknown_effect.rs`(3)。 |
| `crates/evoremote-controller/src/execution.rs` | 仅 15-r2 允许的 recovery credential 不可达路径清理（§5）；无其他 Controller 逻辑改动。 |
| `crates/evoremote-controller/tests/e2_controller.rs` | 追加 2 个 15-r2 回归测试（共 23 个 E2 集成测试）。 |
| `docs/15-e2-controller-implementation.md` | “既有测试未删改”措辞修正 + §11 记录 15-r2 清理。 |

## 2. 端到端链路与 E2 执行权事务对接

### 2.1 完整链路测试（容器内）

测试：`crates/evoremote-runner/tests/e2e.rs::container_e2e_controller_handoff_runner_resume_execute_reverse_bundle`。

链路证据（同一测试内、真实进程内 Controller 守护进程 + Runner）：

1. Controller 创建并完成 handoff flow（含交接包上传/校验/源释放/commit + ready credential 消费）。
2. Runner `open` 并 `begin_attempt`：绑定 attempt/platform/epoch 2，claim start intent（`issued → claimed_unknown`），校验包/恢复 workspace（`notes.txt` 内容、`prebuilt.txt` 重建）、迁移 session 中源路径引用到目标 workspace（保留 `rewrite >= 1` 报告与 migrated session pack）、`session/load` 恢复 ACP session、ack start（`confirmed`，Controller 迁移 `resumed`）。
3. `run_prompt` 经 fake ACP agent 执行：工具请求触发 `fs_write` 写 `result.txt`（`result-payload\n`）与 `terminal` 执行（输出 `terminal-ok`，追加 `terminal-line\n`），结果文件为 `result-payload\nterminal-line\n`。
4. `finish_attempt` 产出 `ExecutionResult`：attempt 进入 `Stopped`，`artifacts` 含 `result.txt`/`notes.txt`/`prebuilt.txt` 的 sha256，`workspace_digest` 前缀 `sha256:`。
5. Controller 事件流包含 `attempt_started`、`session_resumed`、`restore_completed`、`fs_write`、`terminal_spawned`、`terminal_exit`、`session_prompt_completed`、`attempt_completed`，并断言 `fs_write.path/sha256`、`terminal_exit.exit.exit_code=0` 与 operation_id。
6. `export_reverse_bundle` 导出 `quiescent=true`、`zero_increment_claim=false`、epoch 2、文件与 artifact digest；测试用该数据构造反向交接包，经 Controller 反向迁移流程 upload→validate→source-release→commit，owner 切到 epoch 3、活跃 fence `[1,2]`；旧 epoch 2 dispatch/claim 返回 409 `epoch_fenced`，并落 `dispatch`/`claim_start` 拒绝审计与 commit/claim_start/ack_start applied 审计。

### 2.2 Epoch / fence / 启动意图逐条对接

测试：`crates/evoremote-runner/tests/epoch_fence.rs::start_intent_epoch_fence_checks_are_enforced_directly_and_by_runner`。

- commit 前 Runner `begin_attempt` 被 Controller 拒绝 `not_committed`；Runner 持久化 `start_claim rejected:not_committed` 审计，不创建 attempt/effect。
- commit 后 start intent 为 `issued`、未 claim 前 dispatch 返回 423 `start_unknown_frozen`，Controller 审计 `rejected:start_unknown_frozen`。
- ack 先于 claim 返回 409 `start_not_claimed`；错误 attempt/platform 的 claim 返回 409 `second_writer_denied`；错误 intent/platform 的 ack、refused confirmation (`confirmed_resumed=false`) 分别被拒绝 `second_writer_denied`/`start_not_resumed` 并审计。
- 正确身份 claim 幂等（重放 `replayed=true`），仍冻结到 ack；正确 ack 使 start_state `confirmed`、迁移 phase `resumed`、`replayed` 语义正确；ack 后 dispatch 受理。
- Runner 从已确认 intent 启动（claim/ack 重放）成为 epoch 2 唯一活跃 writer；写 `before-reverse.txt` 成功。
- 反向迁移 commit 后：旧 epoch 2 的 claim/ack/dispatch/events/cancel-status/reconcile 全部 409 `epoch_fenced` 并落对应拒绝审计；旧 epoch Runner 下一次 `fs_write_effect` 被 Controller 拒绝 `epoch_fenced`，本地落 `Rejected` effect（`zero_increment_claim=false`）、审计 `rejected:epoch_fenced`、锁存本地冻结 `controller_epoch_fenced` 并落冻结审计；重启 Runner 重放 epoch 2 仍被拒并落 `start_claim rejected:epoch_fenced`，不创建新 effect/attempt。
- 直接 Controller 侧（`e2_controller.rs` 既有测试继续覆盖）旧 epoch fence 持久链、commit/abort 唯一赢家与审计、重启后旧凭据拒绝。

### 2.3 冻结与对账（E2 接口）

测试：`freeze_reconcile.rs` 两项。

- `local_freeze_lease_blocks_dispatch_and_reconcile_requires_authoritative_epoch`：Controller 不可达；4999ms 未冻结，10001ms 心跳失败后按 `FREEZE_LEASE_MS=10_000` 冻结并审计/事件；冻结后本地 `fs_write_effect` 被拒（`LocalFrozen`），持久化 `Rejected` effect（`rejected_local_freeze`、`error_code=runner_locally_frozen`、`zero_increment_claim=false`），不向 Controller dispatch；恢复连通后错误 epoch reconcile 被 409 `epoch_fenced` 拒绝且本地审计、保持冻结；正确 reconcile 清冻结、审计 applied、之后副作用成功。
- `controller_lease_freeze_rejects_dispatch_latches_freeze_and_clears_on_reconcile`：Controller 观察到心跳租约过期，dispatch 返回 423 `runner_frozen`；Runner 落 `Rejected` effect 并锁存 `controller_runner_frozen`，Controller 冻结报告显示 `frozen/requires_reconcile`；reconcile 后清冻结并恢复可写。

## 3. 运行期行为

### 3.1 运行期状态独立于迁移 phase

- `RuntimeState` 与转换表在 `runtime.rs`；所有 `RunnerStore::transition_attempt` 走 `check_transition`；非法转换拒绝并持久化 `runtime_transition rejected:runtime_transition_denied` 审计（不修改状态）；合法转换追加 applied 审计与 `runtime_state_changed` 事件。
- 回归：`runtime_and_lock.rs::runtime_transition_table_is_exhaustive_and_strict`（25 对全覆盖）、`transitions_are_persisted_audited_and_illegal_transitions_leave_state_unchanged`。
- 持久化失败：`persist_failure_latches_store_blocked_and_leaves_memory_and_disk_unchanged` —— 注入持久化失败后 store 锁存 blocked，内存与磁盘保持原样。

### 3.2 锁与并发

- `owner.lock` 使用 `flock(LOCK_EX | LOCK_NB)`；持有者不 unlink，内核在进程死亡时释放；lock 文件保留。
- 回归：`flock_is_released_by_kernel_on_owner_death_and_lock_file_is_retained`、`owner_lock_allows_at_most_one_writer_under_high_concurrency`（16 线程 × 1200 轮，断言无同时双 owner）、`transient_inherited_lock_from_forked_child_is_waited_out`（17-r1：fork 未 exec 子进程瞬态继承锁的 50ms 有界等待，见 §3.7）、`lifecycle.rs::second_live_runner_on_same_state_dir_is_owner_conflict_and_lock_survives`（第二 `Runner::open` 返回 `OwnerConflict`，首次 drop 后锁文件保留且可重开）。

### 3.3 在途效果边界与 unknown-effect（fs / 网络 / terminal）

- 副作用顺序：本地冻结检查 → 持久化 dispatch intent → Controller dispatch accept → 持久化 Applying → 执行 → 持久化完成。重启恢复时：
  - `Applying` → `UnknownRequiresReview`，`effect_status=unknown_requires_review`，`review_decision=pending_operator_review`，`zero_increment_claim=false`，永不重放；attempt → `Blocked`；pending review 事件上报 Controller。
  - `DispatchPending` → `UnappliedAfterRestart`（`not_applied_no_side_effect`），不重放。
  - 终端类在途 effect 恢复时调用 `terminate_orphaned_tree(root_pid,pgid)`，停止证据附到 review。
- fs 测试：`fs_unknown_effect_after_restart_requires_review_and_is_never_replayed` —— apply 后崩溃注入，文件已落地为 `applied-before-crash\n`；重启前外部写入 `operator-sentinel\n`；恢复后 review 为 `UnknownRequiresReview`/pending、`zero_increment_claim=false`、`replayed=false`，文件仍为 sentinel（未重放），attempt Blocked，Controller 收到 `effect_unknown_requires_review`（payload 含 review/zero_increment_claim=false/replayed=false）与 `attempt_blocked`；重复恢复不重复事件；Blocked 后拒绝继续副作用/prompt。
- 网络测试：`network_unknown_effect_after_restart_requires_review_and_is_never_replayed` —— TCP 计数服务器收到 1 次连接与完整 payload 后注入崩溃；恢复后 review 类型/字段一致，等待 150ms 后连接数仍 1、字节数不变（不重连不重发），事件上报 Controller。
- terminal 测试：`terminal_unknown_effect_recovery_kills_orphaned_tree_and_records_stop_evidence` —— 恢复时清理 orphan 进程树并把 stop evidence 附到 unknown-effect review。
- 测试语义不宣称“副作用零增量”：所有 unknown-effect 记录 `zero_increment_claim=false`；本地冻结只证明新派发被拒绝。

### 3.4 终端命令可等待/可终止与进程树停止证据

- `terminal.rs` 在子进程 `pre_exec` 执行 `setpgid(0,0)` 独立进程组；`kill` 第一波 `killpg(pgid, SIGKILL)`，第二波按 `/proc`/`ps` 进程表发现 root 后代（含 setsid 逃逸）并逐 pid SIGKILL 复核；`StopEvidence{root_pid,pgid,tracked_pids,killed_pids,alive_after,stop_confirmed,method:"setpgid+killpg+proc_tree",captured_at_unix_ms}`。
- 回归：
  - `terminal_kill_stops_group_and_escaped_descendants_with_evidence`：fixture 生成同组子进程与 setsid 逃逸后代；断言 `handle.pgid == handle.pid`、kill 后 evidence tracked 包含三者、`stop_confirmed`、`alive_after` 空、`killed_pids` 非空、三者均死亡、wait_for_exit 报 signal 9、release 清空 active。
  - `terminal_wait_exit_output_limit_timeout_and_kill_are_enforced`：等待退出码 7、输出字节上限截断标记、超时错误、kill 后证据与 signal 9。
  - `orphaned_process_tree_is_discovered_from_process_table_and_killed`：仅凭持久 root_pid/pgid 从活进程表发现并终止同组+逃逸后代，附 evidence。

### 3.5 权限、取消、生命周期与幂等

- 权限测试：`lifecycle.rs::permission_modes_auto_approve_and_fail_closed_are_audited_and_enforced`：
  - `AutoApprove`：`Running → WaitingApproval → Running` 经转换表并审计；任务事件 `approval_waiting`（`policy_mode=AutoApprove`）、`approval_resolved`（`decision=selected`、`option_id=allow_once`）；工具真正写 `result.txt` 并执行 terminal；finish 产物 hash 正确。
  - `FailClosed`：同样审计转换与审批事件（`policy_mode=FailClosed`），`approval_resolved.decision=cancelled` 且无 option_id；agent 收到 permission-denied，不产生 fs_write/terminal_spawned 事件，`result.txt` 不落地，finish artifacts 不含该文件，`notes.txt` 保留。
  - 说明：无人值守审批语义（policy 随包/预授予/排队）不在本任务，`WaitingApproval` 仅作为运行期状态与审批事件通路，策略模式限于 FailClosed/AutoApprove/Deny。
- 取消测试：`controller_cancel_request_is_acknowledged_and_exit_confirmed_by_runner`：Controller `POST /v1/tasks/{id}/cancel` 返回 `requested/acknowledged=false/exit_confirmed=false`；Runner `cancel_attempt(reason, true)` 终止长终端树，返回 `ExitConfirmed`、无 pending review、1 条 stop evidence（root/pgid/tracked/stop_confirmed/alive_after 空）、进程死亡、active terminal 清空、attempt Stopped、session/active 清空；Controller 任务 `cancel_state=exit_confirmed`，事件 `cancel_requested`、`cancel_status: [acknowledged, exit_confirmed]`、`attempt_cancelled` 带 reason/stop_evidences；审计 `cancel_task` 与 `report_cancel_status` applied；无 `result.txt`；重启可打开。
- 已完成幂等重放：`completed_attempt_replays_already_completed_without_new_effects_or_events` —— 重启后 `begin_attempt` 返回 `AlreadyCompleted` 且结果字段一致；session/active 为空、State Stopped；effects/events/local audits/Controller 任务事件/Controller 审计数量不增；claim/ack applied 审计数不增；`result.txt` 保持。
- 错误身份拒绝：`wrong_identity_manifest_or_policy_is_rejected_and_audited` —— 重开 Runner 后以错误 attempt/platform/manifest digest/policy version 调用 `begin_attempt`，四次均 `AttemptConflict` 并落 4 条 `start rejected:attempt_conflict` 本地审计；无 session/events/effects 变化，attempt 保持 Running/原 workspace；随后正确 assignment 仍可恢复。
- Runner 注册与鉴权：`controller_client_register_issues_credential_and_rejects_bad_pairing` —— pairing token 注册返回 tenant/runner_id/incarnation/`rt...` credential，heartbeat 成功；错误 pairing token 返回 status 401、code `unauthenticated`、非 transport 错误。

### 3.6 停止边界、中断工具未知语义与快照静止校验（17-r1 P1-1/P1-2）

- **统一故障映射（P1-1）**：`run_prompt` 的 ACP 超时/中断/失去 stdout/prompt 错误统一走 `block_active_attempt`：`enter_stop_boundary(Fault)` 将运行态经转换表置 `Blocked`，在途 `Applying` effect 置 `UnknownRequiresReview`（`pending_operator_review`、`zero_increment_claim=false`），拒绝后续请求/终端/副作用与 finish/继续执行；关闭终端树与 agent session，发出 `attempt_blocked`，清 active 并停心跳。若 prompt 返回后已有 pending review 或状态已 Blocked，也走同一路径并返回 `BlockedForReview`。
- **停止边界先于关停（P1-2）**：`enter_stop_boundary` 在关停 agent/终端前持久化边界：
  - `Finish`：存在 `Applying`/`UnknownRequiresReview` 时转 `Blocked` 并标记未知；仅无在途/未知时转 `Stopping`；
  - `Cancel`：转 `Stopping`，在途 `Applying` 同样置未知，待复核；有未知/pending review 或静止未确认时取消报告 `ExitUnconfirmed` 而非 `ExitConfirmed`；
  - `Fault`：转 `Blocked`；所有边界统一拒绝 `DispatchPending`（`Rejected`）并落审计。
- `terminate_all_terminals` 先取出 terminal→operation 映射再 kill（失败回填，另按 terminal_id 从 `Applying`/`UnknownRequiresReview` effect 兜底），每个被终止终端记 `UnknownRequiresReview` 并附 `StopEvidence`（`stop_confirmed=true`、`alive_after=[]`）；agent 主动 `terminal/kill` 或 `terminal/release` 同样记未知，永不记 `Completed`。
- **快照前提**：`finish_attempt` 在边界后等待 host 请求静止、确认无 active terminal、确认 agent session/reader 已退出，然后对 workspace 做递归 no-symlink（含 root）、no-writer（Linux `/proc/*/cwd` 与 `/proc/*/fd/*`；mac/Unix `lsof -nP -F pcn +D`）、两次快照一致校验；失败落审计并拒绝 `attempt_completed`。`export_reverse_bundle` 复用同样 no-symlink/no-writer/快照校验并审计拒绝。
- 回归：`runtime_faults.rs` 5 项（10s ACP 超时 vs 30s terminal wait 长时探针、丢失 stdout、prompt 错误、agent kill 终端、agent release 终端；均断言 Blocked/unknown 记录与停止证据、worker 死亡/静止、无 `attempt_completed`、finish/继续/新 effect 被拒）；`stop_boundary.rs` 4 项（finish 在途终端→未知→Blocked 不完成；cancel 在途终端→未知→`ExitUnconfirmed`；workspace symlink 拒绝并移除后成功；外部 workspace writer 拒绝并停止后成功）。
- 变异红：§8.1 M7–M11（去掉故障映射、去掉 Finish 边界阻断、强杀终端记 Completed、禁用 symlink 校验、禁用 writer 校验）全部使对应回归测试失败。

### 3.7 安全与资源上限（17-r1 P2/P3）

- **Loopback 强制（P2-1）**：`Runner::open` 拒绝非 loopback `controller_addr` 且不创建/锁定 state dir；`ControllerClient` 所有网络入口（含 `register`）先经 `ensure_loopback`，默认拒绝 `non_loopback_controller_denied`（非 transport 错误），仅显式 `allow_non_loopback=true`/`new_with_loopback_opt_in` opt-in 放行；回归 `security_and_bounds.rs::controller_client_and_runner_require_loopback_unless_explicit_opt_in`，变异 M12 红。
- **Reconcile 响应绑定（P2-2）**：`reconcile_for` 在清本地冻结前校验 `reconciled=true`、`frozen=false`、`authoritative_epoch` 同时等于请求 epoch 与本地 attempt execution_epoch、`attempt_id` 等于本地 attempt；任何不匹配审计 `rejected:reconcile_response_mismatch`、返回 `Protocol` 且保持本地冻结。回归 `reconcile_validates_response_binding_before_clearing_local_freeze`（伪造服务 4 类坏响应 + 1 个匹配响应），变异 M13 红。
- **Fault API feature gate（P2-3）**：`evoremote-runner` 新增 `fault-injection` feature，`FaultInjection`/`arm_crash_after_apply`/`clear_fault`/`take_fault` 注入逻辑用 `#[cfg(feature = "fault-injection")]` 隔离；Cargo 仅以自引用 dev-dependency 在测试启用该 feature。独立临时 crate 仅依赖 path 版本时引用 `EffectGate::arm_crash_after_apply` 编译失败 `E0599`（API 不存在）；`cargo check -p evoremote-runner --lib --no-default-features --offline` 无 warning 通过。
- **ACP/状态总量与深度上限（P2-4）**：`acp.rs` 强制 `MAX_ACP_LINE_BYTES=1MiB`、`MAX_ACP_MESSAGE_BYTES=1MiB`、`MAX_ACP_JSON_DEPTH=48`、`MAX_ACP_UPDATES=256`、`MAX_ACP_UPDATE_BYTES=128KiB`、`MAX_ACP_NOTIFICATIONS=256`、`MAX_ACP_NOTIFICATION_BYTES=128KiB`、stderr 64KiB；`state.rs` 强制 `MAX_STATE_BYTES=8MiB`、`MAX_STATE_JSON_DEPTH=48`、`MAX_EVENT_PAYLOAD_BYTES=256KiB`、`MAX_EVENT_PAYLOAD_DEPTH=32`、`MAX_AUDIT_DETAIL_BYTES=16KiB`（审计 detail 截断）；持久化候选在写盘/应用内存前检查状态总量，拒绝时不改内存/磁盘。回归 `acp_bounds_reject_oversized_line_deep_message_and_oversized_update`、`acp_bounds_reject_update_and_notification_floods`、`state_and_event_limits_reject_oversized_or_deep_payloads_without_mutation`、`state_total_size_limit_rejects_growth_before_disk_or_memory_mutation`；变异 M14–M16 红。
- **显式权限 kind 枚举（P3-1）**：`AcpPermissionOptionKind` 仅接受 `allow_once`/`allow_always`/`reject_once`/`reject_always`；`AutoApprove` 仅在存在非空 `optionId`、无未知 kind、且 kind 为 allow 时选取；未知 kind 落 `rejected:unknown_permission_kind` 审计、取消并带 `reason=unknown_permission_kind`，不按 name/子串匹配。回归 `auto_approve_uses_explicit_permission_kind_and_rejects_spoof_or_unknown_kinds`（`Allow once` 文本 + `reject_once` kind 不被批准、`allow_everything` 未知 kind 拒绝、正常 `allow_once` 批准），变异 M17 红。
- **macOS daemon `O_NONBLOCK` 单独立项（P3-2）**：为既有 Controller 缺陷（`daemon.rs` macOS accept 非阻塞继承）在 PR #17 评论建议单独建 issue（不与 #16 混）；本任务不修改 Controller、不自行开 issue，由 Coordinator 立项。
- **Flock 瞬态继承修复（17-r1 加固）**：`acquire_owner_lock` 对 `LOCK_EX|LOCK_NB` 的 `EWOULDBLOCK` 做 50ms 有界重试（100µs 间隔）；根因是其他线程 fork 但尚未 exec 的子进程在 exec 前持有继承的已锁 open file description（`FD_CLOEXEC` 只在 exec 生效），立即重开可短暂看到锁被占；真实存活 owner 仍返回 `OwnerConflict`。回归 `runtime_and_lock.rs::transient_inherited_lock_from_forked_child_is_waited_out`（父进程持锁 fork，子进程 10ms 后退出，父 drop 后立即重开成功且锁文件保留），变异 M18 红；宿主 30 次 lifecycle 压力复跑中 `OwnerConflict` 为 0（另 4 次来自既有 Controller macOS `O_NONBLOCK` EAGAIN）。

## 4. 测试与验收映射

| 验收要求 | 证据 |
|---|---|
| 容器内端到端：Controller 接收交接包 → Runner 恢复执行 → 产出结果 →（模拟）回迁数据 | `e2e.rs::container_e2e_controller_handoff_runner_resume_execute_reverse_bundle`（容器通过；见 §2.1） |
| 执行权事务对接：epoch/fence/启动意图校验逐条 | `epoch_fence.rs::start_intent_epoch_fence_checks_are_enforced_directly_and_by_runner`（§2.2）+ `e2_controller.rs` 既有 21 项 + 新增 2 项 |
| unknown-effect 处理（fs/网络各一） | `unknown_effect.rs` fs 与 network 各 1 项 + terminal 1 项；`effects.rs` 顺序实现（§3.3） |
| 终端命令等待/终止与进程树停止证据 | `terminal_tree.rs` 3 项 + `lifecycle.rs` cancel（§3.4/§3.5） |
| 运行期状态转换表（含 WaitingApproval 进入/退出） | `runtime_and_lock.rs` 2 项 + `lifecycle.rs` 权限测试（§3.1/§3.5） |
| kill Runner 后按 attempt 语义重启不产生双 writer | `runtime_and_lock.rs` flock 并发 16×1200、`lifecycle.rs` owner conflict/identity conflict、`unknown_effect.rs` 重启恢复、`epoch_fence.rs` 重启重放被拒 |
| 15-r2 两项非阻塞清理 | 本文件 §5 + `e2_controller.rs` 2 项新回归 + `docs/15` §11 |
| 17-r1 P1-1 中断/超时工具映射未知 | `runtime_faults.rs` 5 项（含 10s ACP 超时 vs 30s terminal wait 长时探针）+ 变异 M7 红（§3.6/§8.1） |
| 17-r1 P1-2 停止边界/快照静止/强杀终端未知 | `stop_boundary.rs` 4 项 + `runtime_faults.rs` kill/release 2 项 + 变异 M8–M11 红（§3.6/§8.1） |
| 17-r1 P2-1/2/3/4 安全与上限 | `security_and_bounds.rs` 7 项（loopback、reconcile 绑定、权限枚举、4 项 bounds 探针）+ 无 feature 编译失败 `E0599` + 变异 M12–M16 红（§3.7/§8.1） |
| 17-r1 P3-1 显式权限 kind | `security_and_bounds.rs::auto_approve_uses_explicit_permission_kind_and_rejects_spoof_or_unknown_kinds` + 变异 M17 红（§3.7/§8.1） |
| 17-r1 P3-2 macOS daemon `O_NONBLOCK` 单独立项 | PR #17 评论建议（不混 #16、不自行开 issue、Controller 未改）（§3.7/§7.1） |
| 17-r1 锁瞬态继承回归 | `runtime_and_lock.rs::transient_inherited_lock_from_forked_child_is_waited_out` + 变异 M18 红（§3.2/§3.7/§8.1） |
| `cargo test --workspace` 全绿（只增不减） | 容器：128 passed / 0 failed / 1 ignored；Runner 38 集成测试（新增 17 项 + 既有 21 项，既有测试未删除弱化）（§6/§7） |
| 变异 ≥3 | 17-r1 新增固定副本 12 项变异全部红（§8.1）；§8 既有 6 项记录保留 |
| Mars 离线、容器替代与等价范围表 | 容器端到端通过；Mars 显式 BLOCKED，等价边界见 §7.2/§7.3 |
| `git status` 干净；不 push | 本地提交后核对，详见 §10 |

## 5. 15-r2 复审非阻塞项清理

1. **docs/15 措辞修正**：将“既有测试未删改、未弱化（并发断言按新语义明确化并加强）”改为“既有测试未删除，受新语义影响的断言已按新语义改写并加强（不弱化）”；并在 docs/15 §11 记录清理内容。
2. **recovery credential 不可达路径清理**（`execution.rs`，15-r2 明确允许的唯一 Controller 改动）：
   - 移除 `StoredRecoveryCredential` 与 active recovery credential 状态读写；
   - `unfreeze_source` 现流程：迁移不存在 → 404 `migration_not_found`（审计）；Runner 身份不匹配 → 409 `source_unfreeze_denied`；非 Aborted → 409 `source_unfreeze_denied`（带 phase）；Aborted → 409 `source_unfreeze_denied`（`no recovery credential for migration`）；不修改 fence/phase/state_version，不产生 `source_unfrozen`；
   - 为旧状态兼容保留跳过序列化的 legacy 字段（`AuthorityMigration.recovery_credential`、`FenceRecord.recovery_credential_id`、`AuthorityState.recovery_credentials`）：旧 `authority.json` 可加载，重写后不再输出；`migration_view` 仍输出 `"recovery_credential_id": null`；线类型 `RecoveryCredential`/`UnfreezeBody` 保留；
   - 回归：`source_unfreeze_is_denied_without_issued_recovery_credential_and_fence_stays`（dummy/不匹配/过期凭据、身份不匹配、迁移不存在、Released/Aborted 双阶段、8 条 `rejected:source_unfreeze_denied` + `migration_not_found` 审计、fence 保持 Active、无 unfreeze applied/`source_unfrozen` 事件、phase/state_version 不变）、`legacy_state_with_recovery_credential_fields_loads_and_drops_them_on_rewrite`（注入 legacy 字段后重启可加载，重写后字段移除）。
   - `cargo test -p evoremote-controller --test e2_controller` standalone：23 passed（21 既有 + 2 新增）。

## 6. 本机与容器测试事实

### 6.1 容器（Linux，验收基据）

- 镜像：`evoremote-rust:bookworm`（ID `3ee0639f3a07918d4dc1eafd469bb038e06e46bae86901066478e1b768b142cb`，容器内 rustc/cargo 1.100.1）。
- 命令：

```bash
docker run --rm -v "$PWD":/work:ro -w /work \
  -e CARGO_TARGET_DIR=/tmp/evoremote-target \
  evoremote-rust:bookworm cargo test --workspace
```

- 结果（17-r1 最终复跑）：退出码 0；**128 passed / 0 failed / 1 ignored**：
  - `evoremote-controller` lib：55 passed, 1 ignored（既有 ignored 测试保留）；
  - `tests/e2_controller.rs`：23 passed；
  - `evoremote-protocol` lib：10 passed；
  - `evoremote-runner` 集成测试：38 passed（e2e 1、epoch_fence 1、freeze_reconcile 2、lifecycle 6、runtime_and_lock 6、runtime_faults 5、security_and_bounds 7、stop_boundary 4、terminal_tree 3、unknown_effect 3）；
  - doc-tests：2 passed。
- 17-r1 保留既有主链路证据并复跑通过：E2E、epoch/fence/start intent、Docker 全量、flock 16×1200、unknown-effect fs/网络/terminal 恢复；新增 17 项 Runner 回归/探针测试全部在容器 Linux 通过。

### 6.2 宿主（macOS）事实与已发现 Controller 缺陷

宿主 `cargo test --workspace` 两次全量复跑均未全绿，命中两个 **Controller 侧既有**问题（`daemon.rs`、`session_portability.rs` 相对 HEAD `f80c70a` 均未改动；本 Runner 代码不在失败路径中）：

1. **Controller daemon 在 macOS 上接收连接继承非阻塞导致随机 400**：第一次宿主全量运行 `tests/e2_controller.rs::failure_semantic_commit_abort_race_single_winner_and_audited_loser` 失败，响应为 400 `bad_request` `"read failed: Resource temporarily unavailable (os error 35)"`。根因：`daemon.rs:202-205` 在 listener 上 `set_nonblocking(true)`；`handle_connection`（`daemon.rs:318-341`）对 accept 的 stream 只设读写超时，未清除非阻塞；macOS 上 accept 的 socket 继承 `O_NONBLOCK`，`read_request`（`daemon.rs:362-364`）在客户端字节到达前 `read` 返回 `EAGAIN`（35）并被映射为 400。用 Python 独立复现确认：非阻塞 listener accept 后，即使 `setblocking(False)`，首个 `recv` 仍抛 `BlockingIOError(35, 'Resource temporarily unavailable')`。Linux accept 不继承该标志，故容器全绿。按任务边界未修改 `daemon.rs`，报 Coordinator。
2. **Controller session_portability 测试临时目录碰撞（并行测试隔离缺陷）**：第二次宿主全量运行 `session_portability::tests::rebuild_refuses_content_that_does_not_match_the_manifest` 失败，`report.missing` 期望 1 实际 2（`session_portability.rs:2809`）。根因：测试辅助 `workspace_with`（`session_portability.rs:1929-1941`）用 `evoremote-adapter-<pid>-<uuid_like()>` 建临时目录，而 `uuid_like()`（1944-1953）仅拼接 `SystemTime::now().as_nanos()` 与 pid、无原子计数器；并行测试线程可能在同一时间粒度命中同一目录，互相看到对方写入的文件，导致 manifest 条目数/重建计数偏移。按任务边界未修改 `session_portability.rs`，报 Coordinator。

另：第一次宿主全量运行在 `e2_controller` 失败前已完成 controller lib（55 passed / 1 ignored）；单独运行 `cargo test -p evoremote-controller --test e2_controller` 为 23 passed；Runner 各集成测试在容器 Linux 全量通过，宿主此前各套件单独运行亦通过（本次未以 flake 重跑掩盖失败，按上述根因如实记录）。

17-r1 宿主补充事实：修复前宿主并行 lifecycle 压力可偶发 `Runner::open` 的 `OwnerConflict`（约 1/19），根因与修复见 §3.7 的 flock 瞬态继承；修复后 30 次 lifecycle 压力复跑 `ok=26 other=4 lock=0`，4 次失败全部是上述既有 Controller macOS daemon `O_NONBLOCK`（`acp stdout read failed: Resource temporarily unavailable (os error 35)`），与 Runner 锁修复无关；容器 Linux 下该缺陷不出现且全量 128/0/1 通过。

## 7. 变更/环境边界、Mars 阻塞与等价范围

### 7.1 15-r2 清理边界与 17-r1 改动边界

- Controller 只改 `execution.rs` 的 15-r2 允许路径与对应测试/文档；`daemon.rs`、`session_portability.rs` 等未修改。发现的 daemon/session_portability 缺陷仅报告，不擅改。
- 17-r1 相对 `2f02d26` 只修改 `crates/evoremote-runner`（含 Cargo feature）与 `Cargo.lock`、`docs/16`；Controller/protocol 无 diff；macOS daemon `O_NONBLOCK` 仅按 P3-2 在 PR #17 评论建议单独立 issue，不自行开 issue、不混入 #16。

### 7.2 Mars 阻塞标注

**Mars 未执行（BLOCKED）**：本环境无法访问 Mars 主机/远端环境，未做 Mars 真机或 VM/宿主机编排验证，不声称 Mars 通过。按 Owner 授权使用本地 Docker 容器（Linux bookworm 用户态）做 Controller+Runner 端到端替代验证；Mars 侧验证（含宿主内核级重启、跨主机/真实网络、Mars 文件系统特性）保留为显式待办。

### 7.3 等价范围表

| 验证维度 | 本机 / Docker 容器覆盖 | 与 Mars 的等价范围 | 边界/不等价项 |
|---|---|---|---|
| Controller 交接包接收、validate/release/commit、Runner 恢复执行、结果产物、模拟回迁 | 容器端到端测试通过（§2.1） | 同一 Rust 源码 + 同 Linux 内核进程/文件/flock 语义（容器共享宿主 Linux 内核） | Mars 真机部署、跨主机网络/存储、宿主编排未验证 |
| E2 epoch/fence/启动意图/审计/凭据 | 容器全量测试 + `epoch_fence` / `e2_controller` 通过 | 测试语义等价；fence 持久化与进程重启为进程级语义 | Mars 宿主内核级重启、权威存储跨机持久性未验证 |
| unknown-effect（fs/网络/terminal） | 容器测试通过（fs/网络各一 + terminal；崩溃注入与恢复重放检查） | 同源码逻辑与 Linux 文件/网络/进程语义 | Mars 真实文件系统/网络延迟、真实远端提交边界未验证 |
| 终端等待/终止/进程树证据 | 容器测试通过（`setpgid+killpg` + `/proc` 进程表 + kill(pid,0)） | Linux 内核进程组/信号语义等价 | Mars 宿主进程表/安全策略差异未验证 |
| flock 单 writer 与死亡释放 | 容器 16×1200 并发 + owner 死亡释放测试通过 | 同 Linux 内核 flock 语义 | Mars 发行版/文件系统（NFS/overlay 等）差异未验证 |
| 状态持久化（原子写/fsync/0600/私有随机目录） | 容器/本机测试通过 | 进程级持久化与 rename/fsync 语义等价 | Mars 宿主机断电/内核崩溃语义未验证 |
| 真机 ACP agent 兼容性 | 仅以 fake ACP agent 测试（支持 session/load、工具调用、审批、终端） | 协议层等价（ACP JSON-RPC 2.0 NDJSON） | 未对接真实 OpenCode/`eb-plugin-acp-agent` 进程；真实 agent 行为未验证 |
| 跨主机/多机部署 | 未覆盖 | — | Mars-only，待补 |

## 8. 变异测试（阳性对照）

固定路径副本：`/tmp/evoremote-e3-mutation-fixed`（从当前工作树复制，排除 `.git`/`target`/本地工具配置）；固定构建目录 `/tmp/evoremote-e3-mutation-target`（在容器内运行，环境隔离）。每项注入缺陷后运行对应回归测试，确认测试真实变红：

| 编号 | 变异（注入缺陷） | 目标测试 | 结果 |
|---|---|---|---|
| M1 | `runtime.rs` 允许非法转换 `Running -> Stopped` | `runtime_and_lock.rs::runtime_transition_table_is_exhaustive_and_strict` | FAILED：`allows(running, stopped) mismatch`，left true/right false |
| M2 | `state.rs` 删除非法转换拒绝分支的 `persist_candidate`（拒绝审计不落盘） | `runtime_and_lock.rs::transitions_are_persisted_audited_and_illegal_transitions_leave_state_unchanged` | FAILED：`rejected transition must be audited`，left 0/right 1 |
| M3 | `state.rs::recover_in_flight` 将 `Applying` 恢复为 `Completed` 而非 `UnknownRequiresReview` | `unknown_effect.rs::fs_unknown_effect_after_restart_requires_review_and_is_never_replayed` | FAILED：期望 `BlockedForReview`，实际 `Running` |
| M4 | `state.rs::acquire_owner_lock` 忽略 `flock` 争用（`rc != 0 && false`，不返回 OwnerConflict） | `runtime_and_lock.rs::owner_lock_allows_at_most_one_writer_under_high_concurrency` | FAILED：`two writers held the lock simultaneously`，left 903/right 0 |
| M5 | `terminal.rs` 停止证据中 `killed_pids` 恒为空 | `terminal_tree.rs::terminal_kill_stops_group_and_escaped_descendants_with_evidence` | FAILED：`StopEvidence { killed_pids: [], ... }` 断言失败（进程已清理） |
| M6 | `runner.rs::reconcile_for` 在 reconcile 被拒（含错误 epoch）时也清除本地冻结 | `freeze_reconcile.rs::local_freeze_lease_blocks_dispatch_and_reconcile_requires_authoritative_epoch` | FAILED：`assertion failed: runner.store().is_frozen()` |

变异 6/6 均被测试捕获（≥3 要求满足）。所有变异只在 `/tmp` 副本注入并已还原，工作树未受影响。

### 8.1 17-r1 新增变异（12/12 红）与 feature gate 编译验证

固定脚本：`/tmp/evoremote-e3-mutation-run.sh`（11 项）与 `/tmp/evoremote-e3-mutation-lock.sh`（锁重试 1 项）；在 Docker 容器内从只读挂载工作树复制到 `/tmp/mut-repo`（排除 `.git`/`target`），仅在容器副本注入并逐项还原，不修改宿主工作树；日志 `/tmp/evoremote-e3-mutation-red-17r1.log`、`/tmp/evoremote-e3-mutation-lock-17r1.log`。

| 编号 | 变异（注入缺陷） | 目标测试 | 结果 |
|---|---|---|---|
| M7 | `runner.rs::run_prompt` 故障分支跳过 `block_active_attempt`（不置 Blocked/未知） | `runtime_faults.rs::prompt_error_with_inflight_terminal_blocks_and_marks_unknown` | FAILED：期望 `Blocked` 实际非 Blocked（`runtime_faults.rs:54`） |
| M8 | `state.rs::enter_stop_boundary` Finish 有在途/未知时转为 `Stopping` 而非 `Blocked` | `stop_boundary.rs::finish_with_inflight_terminal_marks_unknown_blocks_and_never_completes` | FAILED：`finish_attempt` 未返回 `BlockedForReview`（`stop_boundary.rs:79`） |
| M9 | `toolhost.rs::handle_terminal_kill` 把被 agent 强杀终端记 `Completed` 而非 `UnknownRequiresReview` | `runtime_faults.rs::agent_killed_terminal_requires_review_and_is_never_completed` | FAILED：prompt 未返回 `BlockedForReview`（`runtime_faults.rs:302`） |
| M10 | 禁用 `validate_workspace_no_symlinks` 与 `walk_workspace` 的 symlink 拒绝 | `stop_boundary.rs::finish_rejects_symlink_in_workspace_and_succeeds_after_removal` | FAILED：finish 未拒绝 symlink（`stop_boundary.rs:309`） |
| M11 | `validate_workspace_no_writers` 恒返回 `Ok` | `stop_boundary.rs::finish_rejects_external_workspace_writer_and_succeeds_after_writer_stops` | FAILED：finish 未拒绝外部 writer（`stop_boundary.rs:378`） |
| M12 | `client.rs::ensure_loopback` 恒返回 `Ok` | `security_and_bounds.rs::controller_client_and_runner_require_loopback_unless_explicit_opt_in` | FAILED：`non_loopback_controller_denied` 断言失败（`security_and_bounds.rs:110`） |
| M13 | `runner.rs::reconcile_for` 不校验响应（`mismatch=None`） | `security_and_bounds.rs::reconcile_validates_response_binding_before_clearing_local_freeze` | FAILED：坏响应未被拒绝（`security_and_bounds.rs:240`） |
| M14 | `acp.rs::read_bounded_line` 关闭行长度上限判断 | `security_and_bounds.rs::acp_bounds_reject_oversized_line_deep_message_and_oversized_update` | FAILED：未产生预期超长行错误（`security_and_bounds.rs:385`） |
| M15 | `state.rs::validate_event_payload` 关闭事件 payload 大小上限 | `security_and_bounds.rs::state_and_event_limits_reject_oversized_or_deep_payloads_without_mutation` | FAILED：超限事件未被拒绝（`security_and_bounds.rs:503`） |
| M16 | `state.rs::persist_candidate` 关闭状态总大小上限检查 | `security_and_bounds.rs::state_total_size_limit_rejects_growth_before_disk_or_memory_mutation` | FAILED：超限增长未被拒绝（`security_and_bounds.rs:629`） |
| M17 | `toolhost.rs` AutoApprove 选项选择忽略 kind，仅看 `optionId` | `security_and_bounds.rs::auto_approve_uses_explicit_permission_kind_and_rejects_spoof_or_unknown_kinds` | FAILED：`Allow once` 文本 + `reject_once` 被误批准并写盘（`security_and_bounds.rs:304`） |
| M18 | `state.rs::acquire_owner_lock` 重试窗口降为 0ms | `runtime_and_lock.rs::transient_inherited_lock_from_forked_child_is_waited_out` | FAILED：立即重开返回 `OwnerConflict`（`runtime_and_lock.rs:441`） |

Feature gate 验证：独立临时 crate `/tmp/evoremote-e3-feature-gate-check` 仅以 path 依赖 `evoremote-runner`（未启用 `fault-injection`），引用 `evoremote_runner::EffectGate::arm_crash_after_apply` 编译失败 `E0599`（`no associated function or constant named arm_crash_after_apply`）；`cargo check -p evoremote-runner --lib --no-default-features --offline` 通过且无 warning（日志 `/tmp/evoremote-e3-feature-gate.log`）。

## 9. 诚实边界与未覆盖项

- **未实现无人值守审批语义**：policy 随包、预授予迁移前 grant+commit 绑 attempt、审批持久队列/次日批量作答属于软缺口另一专章（docs/01 §5.2 设计），本任务未实现；Runner 仅实现运行期 `WaitingApproval` 转换/审计/事件与 `FailClosed`/`AutoApprove`/`Deny` 三种本地权限模式。
- **L4 边界**：导入恢复的是消息、session/checkpoint、workspace 文件与产物（`session/load`），运行期新写文件在目标工作区产生；不宣称进程现场迁移或 PID/句柄/socket 迁移。
- **真实 ACP agent 未验证**：测试用 `evoremote-fake-acp-agent` 驱动 ACP JSON-RPC 流程；未与真实 OpenCode 或 EvoBuddy `eb-plugin-acp-agent` 联调。E4 spike 选型建议 `eb-plugin-acp-agent` 会话层；本仓 Runner 为独立 ACP 客户端/工具宿主实现（对齐其协议、工具宿主与进程树证据语义），未直接依赖 EvoBuddy crate，也未修改 EvoBuddy。
- **未新做 eb-kernel 逐行对照**：本任务没有修改或对照 EvoBuddy `eb-kernel` 源码，不声称 kernel 路径匹配；如需对照义务，应另行按 AGENTS.md 第 17/18 条执行。
- **宿主双缺口**：macOS 宿主上 Controller `daemon.rs` 非阻塞继承与 `session_portability.rs` 测试临时目录碰撞为既有缺陷（§6.2），未修改；以容器 Linux 全量全绿 + 根因复现记录作为当前验证证据，并已报 Coordinator。17-r1 期间宿主压力复跑再次命中 `daemon.rs` 同一 `O_NONBLOCK` EAGAIN，按 P3-2 建议单独开 issue（不混 #16），由 Coordinator 立项。
- **17-r1 平台边界**：workspace no-writer 探针在容器 Linux 走 `/proc/*/cwd` 与 `/proc/*/fd/*` 路径通过；macOS 使用 `lsof -nP -F pcn +D` 的实现存在，但本轮验收证据以容器 Linux 为准，未将 macOS lsof 分支或宿主全量作为验收通过依据。
- **Mars**：显式 BLOCKED（§7.2），不以容器结果替代 Mars 声明。

## 10. 交付核对清单

- Runner 核心可恢复执行、工具宿主、事件回传、审批处置、取消、产物导出与反向包导出：已实现并有 38 个集成测试（§1/§2/§3）。
- 17-r1 P1-1/P1-2：故障映射 Blocked + 未知 effect、停止边界先于关停、强杀终端记未知、快照静止与 workspace no-symlink/no-writer 校验，新增 9 项回归/探针 + 变异 M7–M11 红（§3.6/§8.1）。
- 17-r1 P2/P3：loopback 强制、reconcile 绑定校验、fault API feature gate、ACP/事件/审计/状态上限、显式权限 kind 枚举、macOS daemon 缺陷单独 issue 建议，新增 7 项回归/探针 + 变异 M12–M17 红 + 无 feature 编译 `E0599`（§3.7/§8.1）。
- 17-r1 锁瞬态继承：50ms 有界重试 + 确定性 fork 回归 + 变异 M18 红（§3.7/§8.1）。
- 容器端到端链路（Controller 交接包 → Runner 恢复执行 → 结果产物 → 模拟回迁数据）：`container_e2e_controller_handoff_runner_resume_execute_reverse_bundle` 通过（§2.1）。
- E2 epoch/fence/启动意图逐条对接测试：`start_intent_epoch_fence_checks_are_enforced_directly_and_by_runner`（§2.2）。
- unknown-effect fs/网络各一 + terminal 恢复：`unknown_effect.rs` 3 项通过（§3.3）。
- 运行期状态转换表回归（含 WaitingApproval 进入/退出）、flock 并发 16×1200、persist-first 回滚/blocked、重启恢复、幂等重放、owner 冲突、权限模式、取消 exit_confirmed：通过（§3）。
- 15-r2：docs/15 措辞修正 + recovery credential 不可达路径清理 + 旧状态兼容 + 2 回归测试（§5）。
- 容器 `cargo test --workspace`：128 passed / 0 failed / 1 ignored（§6.1）；宿主复跑发现的既有 Controller 缺陷已复现根因并如实报 Coordinator（§6.2）。
- 变异测试 17-r1 新增 12/12 捕获（§8.1）；§8 既有 6 项记录保留。
- Mars 离线已标注 BLOCKED + 等价范围表（§7）。
- 本地提交、不 push；提交前核对 `git status` 无本地工具配置（`.qoder/`、`.workmux*` 等）。

## 11. 17-r1 复审条目与修复对照

| 复审条目 | 修复位置/行为 | 回归与变异证据 |
|---|---|---|
| P1-1 ACP 超时/中断/失去 stdout/完成前异常 → Blocked + Applying 未知，禁止 finish/继续 | `runner.rs::run_prompt` → `block_active_attempt`；`enter_stop_boundary(Fault)` | `runtime_faults.rs` 5 项（长时 10s vs 30s）；M7 红 |
| P1-2 finish/cancel 先建立停止边界，置在途/超时 tool effect 未知，再关停；快照在 agent/终端静止后 + no-symlink/no-writer；强杀终端记未知 | `state.rs::enter_stop_boundary`、`runner.rs::finish_attempt`/`cancel_attempt`、`toolhost.rs::terminate_all_terminals`/`handle_terminal_kill`/`handle_terminal_release` | `stop_boundary.rs` 4 项 + `runtime_faults.rs` 2 项；M8–M11 红 |
| P2-1 ControllerClient/Runner 环回强制或显式 opt-in | `client.rs::ensure_loopback`、`runner.rs::Runner::open` | `security_and_bounds.rs` loopback 测试；M12 红 |
| P2-2 reconcile 响应绑定校验 | `runner.rs::reconcile_for` | `security_and_bounds.rs` reconcile 测试；M13 红 |
| P2-3 `arm_crash_after_apply` feature gate 隔离 | `Cargo.toml` feature + `effects.rs` `#[cfg(feature = "fault-injection")]` | 无 feature 临时 crate 编译 `E0599` + `--no-default-features` check 通过 |
| P2-4 ACP 输入/output/event/audit/state 总量与深度上限 | `acp.rs` bounds、`state.rs` bounds/候选写前检查 | `security_and_bounds.rs` 4 项 bounds 测试；M14–M16 红 |
| P3-1 AutoApprove 显式 kind 枚举、拒绝未知 kind | `toolhost.rs::AcpPermissionOptionKind` 与 `handle_permission` | `security_and_bounds.rs` 权限 kind 测试；M17 红 |
| P3-2 macOS daemon `O_NONBLOCK` 单独立 issue（不混 #16） | 仅在 PR #17 评论建议；未修改 Controller | 评论记录；§6.2/§9 |
