# EvoRemote M2-Runner：Runner 审批/租约接线与重启审批恢复

- 日期：2027-01-02
- 分支：`c2j/m2-runner`（基于 `origin/main` `575efd3`，含 PR#25 r1、r2 与 r3 复审修复）
- 严格边界：仅修改 `crates/evoremote-runner/` 与本文件 `docs/22-m2-runner-approval.md`；未修改 `crates/evoremote-controller/`、`crates/evoremote-protocol/`、`deploy/`、`docs/02*`、`docs/21*`、`docs/23*`–`docs/25*` 及 EvoBuddy 仓；未修改任何协议 wire schema。

---

## 1. 范围与目标

按 `docs/21-m2-unattended-hardening.md`（§1 C1/C4/G5、§1.2、§4）与 `docs/17-m1-approval-semantics.md`（§4.4–§4.6、§5、§8），在 Runner 端完成：

1. **ToolHost 接入 Controller 既有审批与执行租约协议**：
   - 使用既有 `POST /internal/runners/{id}/approvals`、`POST /internal/runners/{id}/leases/{lease}/begin`、`POST /internal/runners/{id}/leases/{lease}/settle` 路由。
   - **B1 防 `params.scope` 注入绕过**：`parse_approval_scope` 仅从经校验的 `toolCall.toolClass` / `toolCall.kind`（allowlist：`fs_write`/`fs_read`/`terminal`/`network`/`browser`）派生 `ApprovalScope`；缺失或未知 tool class 立即 fail-closed 拒绝；若 agent 传入 `params.scope` 且与派生结果不一致或无法解析，拒绝 `scope_override_rejected` / `invalid_supplied_scope` 并审计。
   - **N1（r2 Blocking）`ControllerEnforced` 下 Runner 自身副作用强制租约与 scope 校验**：
     - `handle_fs_write` 与 `handle_terminal_create` 在创建 effect 记录与 dispatch 之前调用 `require_active_lease_for_effect`，强制要求存在未过期的 `active` 租约且 scope 覆盖本次副作用（`fs_write` 校验 `tool_class == "fs_write"` 及规范化相对路径的 `logical_path_prefix` 边界；`terminal` 校验 `tool_class == "terminal"`）。
     - **R4 过期租约不遮蔽新鲜租约**：`require_active_lease_for_effect` 先将所有 `now > lease.expires_at_unix_ms` 的本地 `active` 租约通过 `close_expired_lease_locally` 标为 `expired` 并审计 `closed:expired`，再在存活租约中匹配；因此过期租约不会遮蔽后续签发的新鲜有效租约。若仅存在覆盖该 effect 的过期租约，返回 `lease_expired` 并落审计。
     - 缺失租约拒绝 `lease_required`、scope 不匹配拒绝 `lease_scope_mismatch`、仅存在已绑定租约拒绝 `lease_bound`、预检过期拒绝 `lease_expired`，均落 `lease_gate` 审计且不创建 effect 记录。
     - `LeaseTrackingRecord` 新增 `#[serde(default)] scope: Option<ApprovalScope>`（兼容既有 v1 `state.json`），经 `approval.scope` 关联并在结算时只结算与本次 effect 匹配的租约。
     - **边界声明（含 R6 披露）**：
       1. 本强制闸门仅覆盖 ToolHost 的 `fs/write_text_file` 与 `terminal/create`；agent 进程内部自行执行的工具调用仍属协作式，不在 Runner 强制范围内。
       2. `Runner::fs_write_effect` 与 `Runner::network_effect`（`crates/evoremote-runner/src/runner.rs:670-705`，`pub` API）在 `ControllerEnforced` 下**不经 N1 租约闸门**、不结算租约、不产生 `lease_gate` 审计。
       3. `terminal` 审批的 `logical_path_prefix` **不约束 `cwd`**：`scope_covers_effect`（`toolhost.rs:376-410`）仅对 `fs_write` 校验路径前缀；`terminal` 仅校验 `tool_class == "terminal"`。
   - **N2 / R1（r2 Major + r3 Blocking）一租约一进程，且 `terminal/create` 不在 spawn 时结算租约**：
     - `handle_terminal_create` 通过 `require_active_lease_for_effect("terminal", None)` 在 `terminal_leases` 互斥锁下原子占位（`claim:{lease_id}`），排除已绑定到存活/未观测退出终端或在途 spawn 的租约；spawn 成功后将占位键切换为真实 `terminal_id`，spawn 失败则释放占位键。**同一份 `terminal` 租约最多驱动一个进程**，第二次 `terminal/create` 被拒 `lease_bound` 并落 `lease_gate` 审计。
     - 进程存活期间租约保持 `active`：在这一**一租约一进程**语义下，G3 撤销屏障在进程退出被观测或被 kill/release 之前保持 `draining`（包含在途 `lease_id`）。（撤回 r2 文档中隐含多进程也可不再提前 `drained` 的表述。）
     - 退出观测与停止边界：`terminal/wait_for_exit` 或 `terminal/output` 返回 `exitStatus` 时结算 `applied`；`terminal/kill`、`terminal/release`（仍存活需 kill 时）及 `terminate_all_terminals` 停止边界结算 `unknown`。
     - **R5 `terminal/release` 自然退出一致记账**：`TerminalManager::release_with_exit` 返回根进程已知退出状态；当 `evidence` 为 `None`（已自然退出且无需收割子孙进程）时，`handle_terminal_release` 调用 `effects.complete_effect`（`observed_by: "release"`）后再结算 `applied`，避免 effect 停留在 `Applying` 导致重启后误转 unknown 复核并 `Blocked`。
     - **R1 二次结算本地拒绝**：`settle_active_lease` 对本地已 `settled` 且 settlement 不同的二次结算直接本地拒绝 `lease_already_settled` 并落审计，不再上送 Controller（避免 `idempotency_conflict` → frozen/Blocked）；`take_terminal_lease` 对已结算租约的兄弟终端跳过结算（记 `skipped:lease_already_settled` 审计），仅做 effect 记录。
     - **已知设计张力**：Controller 当前签发的执行租约 TTL 为 60s（`approval.rs`），长命令执行超过 60s 时会与固定 60s 租约 TTL 冲突（触发租约超时升级复核），需后续在 Controller/协议层决策续租或 TTL 起算点。
   - **N3（r2 Major）已应用 effect 的结算失败 fail-closed**：
     - `fs_write` 与 `terminal/create` 在执行前预检 `now > lease.expires_at_unix_ms`（过期即关闭并跳过，无新鲜租约时拒 `lease_expired` 并审计，不落盘）。
     - 已应用 effect（`fs_write` 落盘成功、终端退出/kill 观测）或 `Unknown` 分类错误后调用 `settle_applied_lease`：除幂等/终态 `lease_already_settled` 外，一旦 Controller 结算失败（无论是传输错误还是 `lease_not_active`/`lease_not_found` 等非传输拒绝），立即 `freeze_locally`、将 attempt 转 `Blocked`、将 effect 标 `unknown`（或落复核审计），并返回明确错误 `effect_applied_but_lease_settle_failed`（区别于未应用，避免 agent 重试造成重复应用）。
   - **N4 / R2（r2 Major + r3 Minor，Runner 侧活性）不可恢复作答拒绝与过期审批进程内解冻**：
     - `consume_approval_answer` 遇到 `lease_expired`、`lease_already_*`、`verify_lease_binding` 失败、非传输 `begin_tracked_lease` 拒绝（`lease_revoked`/`lease_expired`/`fence_mismatch`/`lease_not_active`），以及 **r3 R2 补齐的**审批 TTL 过期（`expired`）、`stale_grant_version` 与 `fingerprint_changed`（`policy_version`/`policy_digest`）拒绝分支时，统一调用 `close_unrecoverable_approval_and_unfreeze` 关闭本地审批（`expired`/`invalid`）并落审计；当无其他未过期 `pending` 审批且无 `draining` 屏障时（`unfreeze_attempt_if_nothing_pending`），将 `WaitingApproval` 的 attempt 恢复为 `Running`。
     - **未作答过期审批进程内恢复**：`ToolHost::ensure_running` 与 `handle_controller_permission` 在 `WaitingApproval` 状态下调用 `recover_expired_pending_approvals`，通过 persist-first 的 `RunnerStore::expire_pending_approvals` 关闭已过期的 `pending` 审批并解冻 attempt（无需重启）。
     - **Controller 侧约束说明（超出 PR#25 边界）**：Controller 在人工作答时即签发固定 60s 租约 TTL、重答一律返回 `already_answered` 且无重签发机制；在离线拉取式场景下迟到消费会导致该次人工作答作废，只能由 agent 重提新审批。Controller 侧改进已由 Coordinator 记入 Controller backlog。
   - **M5 崩溃重投不复活已 settle 租约**：`begin_tracked_lease` 使用唯一 `begin-{lease_id}-e{epoch}-f{fence}` 幂等键；`persist_lease_view` 拒绝以非终态覆盖本地终态；`consume_approval_answer` 与 `begin_tracked_lease` 在本地租约已处于终态时 fail-closed 拒绝，绝不重放 `begin` 或将审批标为 `approved`。
   - **M6 / Minor-7 配置校验对称 fail-closed**：
     - `PermissionMode::AutoApprove` 仅在显式 `ControllerApprovalConfig::legacy_local_auto_approve_for_tests()` 时允许。
     - `PermissionMode::ControllerEnforced` 且 `controller_approval=None` 时，`Runner::open` 返回 `RunnerError::InvalidConfig`；`ToolHost::handle_permission` 返回 `controller_approval_config_missing` 并落审计。
   - **Minor-1 begin 失败不死锁**：自动批准分支 `begin_tracked_lease` 失败时关闭审批（`expired`/`invalid`）并将 `WaitingApproval` 转 `Running`（本地已冻结时转 `Blocked`）。（r3 R7 补回归 `m12_auto_approve_begin_failure_closes_approval_and_never_deadlocks`。）
   - **Minor-2 / R3 不信任 agent 标识、超长过期时间与重启防碰撞**：`handle_controller_permission` 始终由 Runner 自生成 `approval_id` 与 `idempotency_key`（忽略 agent 传入值），并将 `expiresAtUnixMs` 上界钳制到 `now + cfg.approval_ttl_ms`。`next_approval_id` 从**持久化单调计数器** `RunnerState.next_approval_sequence`（`store.next_approval_sequence()`，persist-first）取号并做本地查重（write 前跳过已存在 ID，兼容旧状态文件），保证重启后不会重新生成旧 ID 而覆盖既有本地审批记录。（撤回 r2 文档中不准确的“`approval_exists` 时不覆盖本地已有审批记录”表述。）
   - **Minor-3 拒绝审计补全**：补齐 `fingerprint_changed`（`policy_version`/`policy_digest`）、`missing_execution_lease` 与 `controller_approval_config_missing` 的拒绝审计。
   - **Minor-8 作答校验顺序说明**：Runner `consume_approval_answer` 当前实际校验顺序为：`approval_not_found` → `stale_attempt` → `stale_epoch` → `revoked` → `expired` → `already_answered` → `invalid_state` → 运行期过期检查 → `stale_grant_version` → `fingerprint_changed` → 选项与 `decision_kind` 校验 → `missing_execution_lease` → 本地终态租约守护 → 租约绑定校验 → `lease.begin`。与 `docs/17 §5.3` 存在局部顺序差异（如 `stale_attempt`/`stale_epoch` 先于 `revoked`/`expired`/`already_answered`，`stale_grant_version` 先于 `fingerprint_changed`），此处如实披露。
   - **Minor-10 理论误分类加固**：`effects.rs` 中 `execute_completed` 写入已落盘但 `complete_effect` 因 `"not applying"` 失败时，返回 `EffectError::ApplyFailed { code: "apply_outcome_unknown" }` 而非 `EffectError::Rejected`，确保归类为 `Unknown` 而非 `NotApplied`。
2. **M4 persist-first 错误传播**：
   - 审批/租约/屏障/审计/冻结/状态转换写入路径统一传播持久化错误（`RunnerError::Persistence` / `PersistenceBlocked` 或 `RpcError::internal`），由 `persist_candidate` 锁定 `store.blocked()==true`。
   - **Minor-6 如实说明**：`handle_controller_permission` 在审批落盘失败后尝试 `transition_attempt(Blocked)` 时不再使用 `let _ =` 丢弃错误，而是将任何转换失败信息拼入返回错误。`settle_applied_lease` 中因已进入故障兜底路径，其内部 `freeze_locally` / `transition_attempt(Blocked)` 为 best-effort 兜底并返回明确错误 `effect_applied_but_lease_settle_failed`。
3. **M3 Runner 实际重启路径对账与 G3 撤销屏障恢复**：
   - `Runner::resume_existing` 在 `recover_in_flight` 前无条件调用 `self.reconcile_approvals_on_restart()?` 并刷新 `existing`。
   - `reconcile_approvals_and_barriers_on_restart()` 先对账审批与 `issued` 租约，再对账 G3 `draining` 屏障，最后收集剩余 `active` 租约发起 `settle(unknown)`。

---

## 2. 主要改动文件

| 文件 | 改动摘要 |
|---|---|
| `crates/evoremote-runner/src/state.rs` | `LeaseTrackingRecord` 新增 `#[serde(default)] scope: Option<ApprovalScope>`；`RunnerState` 新增 `#[serde(default)] next_approval_sequence: u64`（R3）；新增 `active_leases_for_attempt`、`next_approval_sequence`、`expire_pending_approvals` |
| `crates/evoremote-runner/src/effects.rs` | Minor-10：`execute_completed` 中 `complete_effect` 返回 `"not applying"` 时归类为 `apply_outcome_unknown`；`fault-injection` 下新增 `arm_fail_terminal_process_bind` 用于触发 M16 真实 `MaybeApplied` 路径 |
| `crates/evoremote-runner/src/lib.rs` | 导出 `ReleaseOutcome` |
| `crates/evoremote-runner/src/terminal.rs` | 新增 `ReleaseOutcome` 与 `TerminalManager::release_with_exit`（R5） |
| `crates/evoremote-runner/src/runner.rs` | Minor-7：`Runner::open` 拒绝 `ControllerEnforced` + `controller_approval=None`（`InvalidConfig`） |
| `crates/evoremote-runner/src/toolhost.rs` | N1/R4 租约闸门与过期关闭；R1 一租约一进程占位/重键、二次结算本地拒绝、`take_terminal_lease` 跳过已结算租约；R2 `expired`/`stale_grant_version`/`fingerprint_changed` 解冻与 `recover_expired_pending_approvals`；R3 持久化 `next_approval_sequence` 与查重；R5 `release_with_exit` 完成 effect；N3 `settle_applied_lease`；Minor-1/2/3/6 |
| `crates/evoremote-runner/tests/common/mod.rs` | `test_approval_policy()` 增加 `fs_write` 声明（`requires_approval`） |
| `crates/evoremote-runner/tests/security_and_bounds.rs` | `RunnerState` 测试字面量补齐 `next_approval_sequence: 0`（无断言改动） |
| `crates/evoremote-runner/tests/m2_runner_approval.rs` | r2 22 个 + r3 15 个（R1–R5、N2 观测面、M12/M13/M14/M16、N5 dispatch 拒绝/LocalFrozen），共 37 个集成测试；修复 `BlackholeAfterProxy` 与 mock controller 在 macOS/BSD 上继承 non-blocking socket 导致的偶发 `WouldBlock` 丢包 |

---

## 3. 测试清单（`crates/evoremote-runner/tests/m2_runner_approval.rs`，共 37 个）

原有/强化（15 个）：
1. `controller_enforced_auto_approval_runs_lease_begin_and_settle_with_exact_allow_once`
2. `controller_enforced_pending_freezes_side_effects_until_human_answer_and_lease_begin`
3. `controller_enforced_rejects_ambiguous_or_unknown_provider_kinds_and_stays_pending`
4. `local_auto_approve_is_forbidden_for_m1_m2_profiles`
5. `controller_enforced_denied_policy_and_default_profile_fail_closed`
6. `controller_enforced_revoke_blocks_new_begin_and_allows_active_settle_exception`
7. `controller_enforced_unreachable_controller_freezes_locally_without_auto_approve`
8. `runner_restart_reconciles_pending_expired_stale_epoch_and_active_lease`
9. `g3_revocation_barrier_restart_recovery_wait_drain_and_timeout_escalation`
10. `b1_agent_supplied_scope_cannot_bypass_approval_or_policy`
11. `m2_production_effects_automatically_settle_leases_for_sequential_calls`
12. `m3_runner_open_and_begin_attempt_reconcile_approvals_without_manual_call`
13. `m4_persist_first_failure_propagates_and_blocks_store`
14. `m5_redelivered_answer_after_begin_and_settle_unknown_does_not_resurrect_lease`
15. `answer_validation_priority_decision_kind_and_v1_state_compat`

r2 回归（7 个）：
16. `n1_controller_enforced_rejects_effects_without_active_lease_or_mismatched_scope`
17. `n2_terminal_lease_stays_active_until_exit_or_kill_and_keeps_g3_barrier_draining`
18. `n3_applied_effect_settle_rejection_and_expired_lease_precheck_fail_closed`
19. `n4_late_answer_with_expired_lease_closes_approval_and_unfreezes_attempt`
20. `n5_settlement_classification_not_applied_and_unknown_via_toolhost`
21. `m1_m2_m3_m7_agent_fields_untrusted_audit_gaps_and_invalid_config`
22. `m4_m5_transport_freeze_and_binding_validation_regressions`

r3 回归（15 个）：
23. `r1_terminal_lease_is_bound_to_one_process_and_rejects_further_spawns`
24. `r1_revoked_lease_cannot_spawn_and_barrier_drains_only_after_the_bound_process_ends`
25. `r1_one_approval_two_commands_then_terminate_all_does_not_freeze`
26. `r1_settled_lease_is_never_settled_a_second_time_with_another_result`
27. `r1_terminal_bound_to_a_settled_lease_gets_effect_bookkeeping_only`
28. `r2_unrecoverable_answer_rejections_close_the_approval_and_unfreeze_the_attempt`
29. `r2_unanswered_approval_that_expired_unfreezes_the_attempt_in_process`
30. `r3_approval_ids_never_collide_across_a_restart`
31. `r4_expired_lease_is_closed_locally_and_does_not_shadow_a_fresh_lease`
32. `r5_release_after_a_natural_exit_completes_the_effect_and_survives_restart`
33. `n2_output_and_release_observation_surfaces_settle_the_bound_lease_consistently`
34. `m12_auto_approve_begin_failure_closes_approval_and_never_deadlocks`
35. `m13_m14_settle_transport_failures_freeze_locally`
36. `m16_apply_outcome_unknown_settles_the_lease_as_unknown`
37. `n5_dispatch_rejection_and_local_freeze_settle_not_applied`

---

## 4. 全量测试结果

- r2 基线（`fa607d0`）：247 passed / 0 failed / 1 ignored
- r3 修复后实测 `cargo test --workspace --no-fail-fast`：**261 passed / 1 failed / 1 ignored**（唯一失败为既有 M1 测试 `security_and_bounds::acp_bounds_reject_update_and_notification_floods` 在并行负载下超过 30s 超时，与 r3c §C 记录一致；单独复跑该测试 `1 passed / 0 failed`，耗时 13.32s）
- 稳定性：`cargo test -p evoremote-runner --test m2_runner_approval -- --test-threads=4` 连续 20 次 → **20/20 通过**（每次 37 passed / 0 failed，修复 `BlackholeAfterProxy` non-blocking 继承问题后 0 失败）

---

## 5. 变异验证（`/tmp/r3-fix-mut` 副本执行，均已还原并核对 SHA-256）

### 5.1 r2 声明的 6 项（r3c §D.1 已在 `fa607d0` 独立复现 6/6 KILLED）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| `mut_n1_no_lease_bypass` | `require_active_lease_for_effect` 直接返回 `Ok(None)` | `n1_controller_enforced_rejects_effects_without_active_lease_or_mismatched_scope` | KILLED (rc=101) |
| `mut_n1_cross_class_scope` | `scope_covers_effect` 跨 `tool_class` 返回 `true` | `n1_controller_enforced_rejects_effects_without_active_lease_or_mismatched_scope` | KILLED (rc=101) |
| `mut_n2_spawn_settle` | `handle_terminal_create` 在 spawn 成功时即结算 `applied` | `n2_terminal_lease_stays_active_until_exit_or_kill_and_keeps_g3_barrier_draining` | KILLED (rc=101) |
| `mut_n3_no_freeze_on_settle_reject` | `settle_applied_lease` 跳过 `freeze_locally` | `n3_applied_effect_settle_rejection_and_expired_lease_precheck_fail_closed` | KILLED (rc=101) |
| `mut_n5_crash_to_not_applied` | `classify_effect_error_settlement` 将 `SimulatedCrash`/`Persistence` 归为 `NotApplied` | `n5_settlement_classification_not_applied_and_unknown_via_toolhost` | KILLED (rc=101) |
| `mut_m2_no_expiry_clamp` | `handle_controller_permission` 不钳制 `expiresAtUnixMs` 到 `max_expires_at` | `m1_m2_m3_m7_agent_fields_untrusted_audit_gaps_and_invalid_config` | KILLED (rc=101) |

### 5.2 r3 新增 12 项（`/tmp/r3-fix-mut/run_mut.py`，`ALL_RESTORED_SHA_OK=True`）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| `R1_no_bound_filter` | `require_active_lease_for_effect` 跳过 `terminal_leases` 已绑定检查 | `r1_terminal_lease_is_bound_to_one_process_and_rejects_further_spawns` | KILLED (rc=101) |
| `R1_no_second_settle_local_reject` | `settle_active_lease` 跳过本地 `settled` 不同结果拒绝 | `r1_settled_lease_is_never_settled_a_second_time_with_another_result` | KILLED (rc=101) |
| `R2_expired_no_unfreeze` | `consume_approval_answer` 过期拒绝分支跳过 `close_unrecoverable_approval_and_unfreeze` | `r2_unrecoverable_answer_rejections_close_the_approval_and_unfreeze_the_attempt` | KILLED (rc=101) |
| `R2_unanswered_no_recover` | `recover_expired_pending_approvals` 直接返回 `Ok(())` | `r2_unanswered_approval_that_expired_unfreezes_the_attempt_in_process` | KILLED (rc=101) |
| `R3_non_persistent_approval_seq` | `RunnerStore::next_approval_sequence` 固定返回 `1` 不持久化 | `r3_approval_ids_never_collide_across_a_restart` | KILLED (rc=101) |
| `R4_expired_lease_shadows_fresh` | `require_active_lease_for_effect` 不跳过过期租约 | `r4_expired_lease_is_closed_locally_and_does_not_shadow_a_fresh_lease` | KILLED (rc=101) |
| `R5_release_exited_skips_complete_effect` | `handle_terminal_release` 自然退出分支跳过 `complete_effect` | `r5_release_after_a_natural_exit_completes_the_effect_and_survives_restart` | KILLED (rc=101) |
| `M12_autoapprove_begin_failure_no_unfreeze` | 自动批准 begin 失败分支跳过退出 `WaitingApproval` | `m12_auto_approve_begin_failure_closes_approval_and_never_deadlocks` | KILLED (rc=101) |
| `M13_settle_no_freeze_on_transport` | `settle_active_lease` 传输失败不冻结 | `m13_m14_settle_transport_failures_freeze_locally` | KILLED (rc=101) |
| `M14_restart_settle_no_freeze_on_transport` | 重启对账 `settle(unknown)` 传输失败不冻结 | `m13_m14_settle_transport_failures_freeze_locally` | KILLED (rc=101) |
| `M16_apply_outcome_unknown_to_applied` | `apply_outcome_unknown` 改为 `LeaseSettlement::Applied` | `m16_apply_outcome_unknown_settles_the_lease_as_unknown` | KILLED (rc=101) |
| `M27_rejected_to_unknown` | `EffectError::Rejected` 改为 `LeaseSettlement::Unknown` | `n5_dispatch_rejection_and_local_freeze_settle_not_applied` | KILLED (rc=101) |

结果：r3 新增 **12/12 KILLED**，每个变异还原后 SHA-256 与工作树一致（`ALL_RESTORED_SHA_OK=True`），主工作树源码未受变异影响。

---

## 6. 诚实未验证边界与已知约束

1. **仅本机 macOS loopback 验证**：未在 Linux、mainline 内核、真实容器或 Mars 真机上验证。
2. **Runner 拉取人工作答路由尚未存在于 Controller**：`INTERNAL_RUNNER_ROUTES` 无 `GET /internal/runners/{id}/approvals/{approval}` 拉取路由；人工作答通过 `ToolHost::consume_approval_answer` / `Runner::consume_approval_answer` 显式投递消费。
3. **agent 内部工具与直调 `Runner::fs_write_effect`/`network_effect` 边界**：N1 仅对 ToolHost 的 `fs/write_text_file` 与 `terminal/create` 强制租约/scope；`Runner::fs_write_effect`/`network_effect` 不经闸门；`terminal` 审批的 `logical_path_prefix` 不约束 `cwd`；agent 进程内部自行执行的工具不在 Runner 强制范围。
4. **长命令与 Controller 60s 租约 TTL 张力（N2/N4）**：Controller 当前签发固定 60s TTL 租约且重答一律 `already_answered` 无重签发；Runner 侧已做过期关闭与解冻保证活性，Controller 侧改进由 Coordinator 记入 backlog。
5. **真实断网 / 真实 `SIGKILL` 进程崩溃 + 多容器竞态**：当前测试在本机回环 TCP + 重启 `RunnerStore`/`Runner` 实例条件下验证；真实网络分区、内核级断连与 Mars 多实例环境待后续复验。
6. **M2 前 4 项生产 gate**（威胁模型、秘密注入范围、生产网络出口实测、镜像签名/SBOM/漏洞门）仍保持未闭合。
