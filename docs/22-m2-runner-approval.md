# EvoRemote M2-Runner：Runner 审批/租约接线与重启审批恢复

- 日期：2026-12-31
- 分支：`c2j/m2-runner`（基于 `origin/main` `cd6a571`，含 PR#25 r1 复审修复）
- 严格边界：仅修改 `crates/evoremote-runner/` 与本文件 `docs/22-m2-runner-approval.md`；未修改 `crates/evoremote-controller/`、`crates/evoremote-protocol/`、`deploy/`、`docs/21*`、其他文档及 EvoBuddy 仓；未修改任何协议 wire schema。

---

## 1. 范围与目标

按 `docs/21-m2-unattended-hardening.md`（§1 C1/C4/G5、§1.2、§4）与 `docs/17-m1-approval-semantics.md`（§4.4–§4.6、§5、§8），在 Runner 端完成：

1. **ToolHost 接入 Controller 既有审批与执行租约协议**：
   - 使用既有 `POST /internal/runners/{id}/approvals`、`POST /internal/runners/{id}/leases/{lease}/begin`、`POST /internal/runners/{id}/leases/{lease}/settle` 路由。
   - **B1 防 `params.scope` 注入绕过**：`parse_approval_scope` 仅从经校验的 `toolCall.toolClass` / `toolCall.kind`（allowlist：`fs_write`/`fs_read`/`terminal`/`network`/`browser`）派生 `ApprovalScope`；缺失或未知 tool class 立即 fail-closed 拒绝（不再默认 `fs_write`）；若 agent 传入 `params.scope` 且与派生结果不一致或无法解析，拒绝 `scope_override_rejected` / `invalid_supplied_scope` 并审计。
   - 创建审批前进入 `RuntimeState::WaitingApproval` 冻结副作用；`ensure_effects_allowed()` 同时校验 `store.blocked()` 与尝试状态，`handle_fs_write` 与 `handle_terminal_create` 在 `WaitingApproval`、持久化阻塞或非 `Running` 状态时立即拒写/拒启动。
   - **M2 生产 effect 自动结算租约**：`ControllerEnforced` 模式下，`handle_fs_write` 与 `handle_terminal_create` 按实际结果自动调用 `settle_active_lease`（成功 `applied`，未知分类 `unknown`，确定未应用 `not_applied`）；Controller 结算失败 fail-closed 传播，避免遗留 active 租约阻塞后续权限请求。
   - 消费作答（`consume_approval_answer`）由 `answer_consume_lock` 串行化，严格按优先级返回错误码（`revoked` / `expired` / `already_answered` / `invalid_state`），核对 `decision_kind`、精确 provider-kind 集合 `{allow_once, allow_always, reject_once, reject_always}`、唯一非空 `option_id`、`task_id`/`attempt_id`/`execution_epoch`/`grant_version`/`policy_version`/`policy_digest`，并在允许类选项应用前完成 `lease.begin`。
   - **M5 崩溃重投不复活已 settle 租约**：`begin_tracked_lease` 要求唯一 `begin-{lease_id}-e{epoch}-f{fence}` 幂等键（移除 `"begin-lease"` 回退）；`persist_lease_view` 拒绝以非终态覆盖本地终态（`settled`/`expired`/`revoked`/`invalid`）；`consume_approval_answer` 与 `begin_tracked_lease` 在本地租约已处于终态时 fail-closed 拒绝，绝不重放 `begin` 或将审批标为 `approved`。
   - **M6 本地 `AutoApprove` 配置 fail-closed**：`PermissionMode::AutoApprove` 在 `controller_approval=None` 与 `allow_local_auto_approve=false` 时均被 `Runner::open` 和 `ToolHost::handle_permission` 拒绝（后者落 `rejected:local_auto_approve_forbidden` 审计）；仅显式调用 `ControllerApprovalConfig::legacy_local_auto_approve_for_tests()` 的旧测试路径允许本地 `AutoApprove`。
   - 移除未读取的死配置 `require_lease_begin`；`ControllerEnforced` 路径始终强制 `lease.begin`。
   - 结算租约（`settle_active_lease`）使用租约不可变 `fence_token`（docs/17 §4.6 settle 例外），撤销推进 `current_fence` 后 `active` 租约仍可结算排空屏障，且撤销后的 stale `begin` fail-closed 拒绝。
   - 控制面失联（传输错误或 frozen 响应）立即本地冻结（`store.freeze_locally`）、落审计、返回 `cancelled`，不假装成功、不自动批准。
2. **M4 persist-first 错误传播**：
   - 新增审批/租约/屏障/审计/冻结/状态转换写入路径不再用 `let _ =` 丢弃持久化错误，统一传播为 `Err`（`RunnerError::Persistence` / `PersistenceBlocked` 或 `RpcError::internal`），由 `persist_candidate` 锁定 `store.blocked()==true` 防止内存与磁盘静默分叉。
   - `handle_controller_permission` 在 `WaitingApproval` 转换遇到持久化失败时直接返回 `Err`（不误报 `waiting_approval_transition_denied`）。
3. **M3 Runner 实际重启路径对账与 G3 撤销屏障恢复**：
   - `RunnerState` 新增 `#[serde(default)]` 字段 `approvals`、`leases`、`barriers`（兼容既有 v1 `state.json`）。
   - `Runner::resume_existing`（`Runner::open` + `begin_attempt` 实际重启路径）在执行 `recover_in_flight` 前无条件调用 `self.reconcile_approvals_on_restart()?` 并刷新 `existing`；不再依赖测试手工调用。
   - `RunnerStore::reconcile_approvals_and_barriers_on_restart()` 顺序修正为：先对账审批与 `issued` 租约，再对账 G3 `draining` 屏障（超时升级的租约逐条落 `lease_reconcile` 审计与 `lease_unknown_effect_escalated` 事件，且 `pending_lease_ids` 仅在变化时置 `changed=true`），最后再收集仍为 `active` 的租约（避免对已超时/已升级租约重复发起 `settle(unknown)`）。
   - `has_unresolved_pending_approval` 同时校验 `attempt_id` 与 `execution_epoch`。

---

## 2. 主要改动文件

| 文件 | 改动摘要 |
|---|---|
| `crates/evoremote-runner/src/client.rs` | 新增 `LeaseView`、`BarrierView`、`ApprovalCreateView`、`LeaseBeginView`、`LeaseSettleView`（`deny_unknown_fields`）及 `create_approval` / `begin_lease` / `settle_lease` |
| `crates/evoremote-runner/src/state.rs` | 新增 `ApprovalTrackingRecord`、`LeaseTrackingRecord`、`BarrierTrackingRecord`、`ApprovalRecoveryReport`；公开 `RunnerStore::now()`；`has_unresolved_pending_approval` 校验 `execution_epoch`；修正重启对账顺序、draining `changed=true` 条件及屏障超时逐租约审计/事件 |
| `crates/evoremote-runner/src/toolhost.rs` | B1 严格派生 `scope` 并拒绝覆盖/缺失/未知 class；M2 `handle_fs_write`/`handle_terminal_create` 自动 settle active 租约；M4 消除新路径 `let _ =` 忽略错误并校验 `store.blocked()`；M5 串行消费锁、唯一 `begin` 幂等键、拒绝覆盖/重放终态租约；M6 `controller_approval=None` fail-closed；移除死配置 `require_lease_begin`；修正 answer 错误码优先级与 `decision_kind` 校验 |
| `crates/evoremote-runner/src/runner.rs` | `Runner::open` 仅在显式 legacy opt-in 时允许 `AutoApprove`；`resume_existing` 无条件调用 `reconcile_approvals_on_restart()`；`reconcile_approvals_on_restart` 传播所有持久化错误；`has_unresolved_pending_approval` 传入 `execution_epoch` |
| `crates/evoremote-runner/src/lib.rs` | 导出新增公共类型 |
| `crates/evoremote-runner/tests/lifecycle.rs` / `security_and_bounds.rs` | 既有 legacy `AutoApprove` 测试显式调用 `ControllerApprovalConfig::legacy_local_auto_approve_for_tests()`；`security_and_bounds.rs` 补全 3 个空 `Vec` 字段 |
| `crates/evoremote-runner/tests/m2_runner_approval.rs` | 15 个集成测试（原 9 个强化 + 新增 6 个 B1/M2/M3/M4/M5/兼容与优先级回归） |

---

## 3. 新增/强化测试清单（`crates/evoremote-runner/tests/m2_runner_approval.rs`，共 15 个）

1. `controller_enforced_auto_approval_runs_lease_begin_and_settle_with_exact_allow_once`
2. `controller_enforced_pending_freezes_side_effects_until_human_answer_and_lease_begin`
3. `controller_enforced_rejects_ambiguous_or_unknown_provider_kinds_and_stays_pending`
4. `local_auto_approve_is_forbidden_for_m1_m2_profiles`（含 `controller_approval=None` fail-closed 断言）
5. `controller_enforced_denied_policy_and_default_profile_fail_closed`
6. `controller_enforced_revoke_blocks_new_begin_and_allows_active_settle_exception`（强化为校验具体拒绝错误码集合）
7. `controller_enforced_unreachable_controller_freezes_locally_without_auto_approve`
8. `runner_restart_reconciles_pending_expired_stale_epoch_and_active_lease`（新增 stale-epoch `issued` 租约断言）
9. `g3_revocation_barrier_restart_recovery_wait_drain_and_timeout_escalation`（Case C 新增逐租约审计与事件断言）
10. `b1_agent_supplied_scope_cannot_bypass_approval_or_policy`（`browser`/`network` 注入 `params.scope` 均拒 `scope_override_rejected`；缺失/未知 class 拒绝）
11. `m2_production_effects_automatically_settle_leases_for_sequential_calls`（连续 `terminal/create` 与 `fs/write_text_file` 自动结算 `applied`，无手工 `settle_active_lease`、无 `lease_conflict`）
12. `m3_runner_open_and_begin_attempt_reconcile_approvals_without_manual_call`（仅经 `Runner::open` + `begin_attempt` 自动完成过期审批/过期租约关闭及遗留 active 租约 `unknown` 结算）
13. `m4_persist_first_failure_propagates_and_blocks_store`（以非空目录 `state.json/` 触发 `EISDIR`，断言错误传播、`store.blocked()==true` 及后续 effect 拒 `persistence_blocked`）
14. `m5_redelivered_answer_after_begin_and_settle_unknown_does_not_resurrect_lease`（`pending` → `begin` → `settle(unknown)` → 重投同一作答拒绝 `lease_already_settled`，状态不复活、审批不标 `approved`）
15. `answer_validation_priority_decision_kind_and_v1_state_compat`（缺新字段 v1 `state.json` 兼容加载、`expired`/`already_answered`/`invalid_decision_kind` 校验）

---

## 4. 全量测试结果

- r1 基线：223 passed / 0 failed / 1 ignored
- 本次 r2 实测 `cargo test --workspace --no-fail-fast`：**229 passed / 0 failed / 1 ignored**（exit 0，含 `m2_runner_approval.rs` 15/15 通过）

---

## 5. 变异验证（`/tmp` 副本执行，已清理）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| `mut1_disable_waiting_approval_freeze` | `toolhost.rs` 中 `WaitingApproval` 分支改为 `Ok(())` | `controller_enforced_pending_freezes_side_effects_until_human_answer_and_lease_begin` | FAILED (rc=101) |
| `mut2_trust_params_scope` | `toolhost.rs` 中 `parse_approval_scope` 恢复信任 `params.scope` | `b1_agent_supplied_scope_cannot_bypass_approval_or_policy` | FAILED (rc=101) |
| `mut3_disable_auto_settle` | `toolhost.rs` 中 `settle_active_lease_for_effect` 直接返回 `Ok(())` | `m2_production_effects_automatically_settle_leases_for_sequential_calls` | FAILED (rc=101) |
| `mut4_disable_restart_reconcile_call` | `runner.rs` 中移除 `resume_existing` 内的 `reconcile_approvals_on_restart()` 调用 | `m3_runner_open_and_begin_attempt_reconcile_approvals_without_manual_call` | FAILED (rc=101) |
| `mut5_disable_m5_terminal_lease_guard` | `toolhost.rs` 中 `is_terminal_lease_state` 恒返回 `false` | `m5_redelivered_answer_after_begin_and_settle_unknown_does_not_resurrect_lease` | FAILED (rc=101) |

结果：5/5 变异全部检出（`ALL_RED=True`），主工作树源码未受变异影响。

---

## 6. 诚实未验证边界与已知约束

1. **仅本机 macOS loopback 验证**：未在 Linux、mainline 内核、真实容器或 Mars 真机上验证。
2. **Runner 拉取人工作答路由尚未存在于 Controller**：`INTERNAL_RUNNER_ROUTES` 无 `GET /internal/runners/{id}/approvals/{approval}` 拉取路由；人工作答通过 `ToolHost::consume_approval_answer` / `Runner::consume_approval_answer` 显式投递消费并完成 `lease.begin`。后续如需 Runner 自主轮询拉取，需在 Controller/protocol 侧补只读查询路由。
3. **真实断网 / 真实 `SIGKILL` 进程崩溃 + 多容器竞态**：当前测试在本机回环 TCP + 重启 `RunnerStore`/`Runner` 实例条件下验证；真实网络分区、内核级断连与 Mars 多实例环境待后续复验。
4. **M2 前 4 项生产 gate**（威胁模型、秘密注入范围、生产网络出口实测、镜像签名/SBOM/漏洞门）仍保持未闭合，不由本交付宣称关闭。
