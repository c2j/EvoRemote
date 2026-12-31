# EvoRemote M2-Runner：Runner 审批/租约接线与重启审批恢复

- 日期：2026-12-31
- 分支：`c2j/m2-runner`（基于 `origin/main` `cd6a571`）
- 严格边界：仅修改 `crates/evoremote-runner/` 与新增本文件 `docs/22-m2-runner-approval.md`；未修改 `crates/evoremote-controller/`、`crates/evoremote-protocol/`、`deploy/`、`docs/21*`、其他文档及 EvoBuddy 仓；未修改任何协议 wire schema。

---

## 1. 范围与目标

按 `docs/21-m2-unattended-hardening.md`（§1 C1/C4/G5、§1.2、§4）与 `docs/17-m1-approval-semantics.md`（§4.4–§4.6、§5、§8），在 Runner 端完成：

1. **ToolHost 接入 Controller 既有审批与执行租约协议**：
   - 使用既有 `POST /internal/runners/{id}/approvals`、`POST /internal/runners/{id}/leases/{lease}/begin`、`POST /internal/runners/{id}/leases/{lease}/settle` 路由。
   - 创建审批前进入 `RuntimeState::WaitingApproval` 冻结副作用；`handle_fs_write` 与 `handle_terminal_create` 均校验 `ensure_effects_allowed()`，处于 `WaitingApproval` 或非 `Running` 状态时立即拒写/拒启动（`approval_waiting_frozen` / `attempt_not_running`）。
   - 消费作答（`consume_approval_answer`）严格核对精确 provider-kind 集合 `{allow_once, allow_always, reject_once, reject_always}`、唯一非空 `option_id`、`task_id`/`attempt_id`/`execution_epoch`/`grant_version`/`policy_version`/`policy_digest`、未过期、非撤销/非非法态，并在允许类选项应用前完成 `lease.begin`。
   - **绝不自动批准**：新增 `PermissionMode::ControllerEnforced`；保留既有 `PermissionMode::AutoApprove` 仅用于未启用 `controller_approval` 的旧测试，M1/M2 profile（`allow_local_auto_approve == false`）在 `Runner::open` 返回 `RunnerError::InvalidConfig`，在 `ToolHost::handle_permission` fail-closed 拒绝并落审计 `rejected:local_auto_approve_forbidden`。
   - 结算租约（`settle_active_lease`）使用租约不可变 `fence_token`（docs/17 §4.6 settle 例外），撤销推进 `current_fence` 后 `active` 租约仍可结算排空屏障，且新 `begin` 仍 fail-closed 拒绝。
   - 控制面失联（传输错误或 frozen 响应）立即本地冻结（`store.freeze_locally`）、落审计、返回 `cancelled`，不假装成功、不自动批准。
2. **Runner 崩溃重启审批恢复与 G3 撤销屏障恢复**：
   - `RunnerState` 新增 `#[serde(default)]` 字段 `approvals`、`leases`、`barriers`（兼容既有 v1 `state.json`），所有写入走 persist-first `persist_candidate`。
   - `RunnerStore::reconcile_approvals_and_barriers_on_restart()` 在重启时对账：
     - stale attempt/epoch 的 pending 审批 → 关闭 `invalid`（`stale_attempt_or_epoch`）并审计；
     - 已过期的 pending 审批 → 关闭 `expired` 并审计；
     - 仍有效的 pending 审批 → 保持 `pending`，且 `Runner::resume_existing` 在存在未关闭有效 pending 审批或 `draining` 屏障时保持 `RuntimeState::WaitingApproval`，不静默切回 `Running`；
     - stale/expired 的 `issued` 租约 → 关闭 `invalid`/`expired` 并审计；
     - 崩溃遗留的 `active` 租约 → `Runner::reconcile_approvals_on_restart()` 用持久化不可变 `fence_token` 向 Controller 结算为 `unknown`（绝不重放、绝不伪造为 `not_applied`）；Controller 不可达/拒绝时本地冻结并转 `Blocked`；
     - G3 `draining` 撤销屏障：未到期且有未结算租约时保持 `draining`；全部登记租约已 `settled` 时转 `drained`（且即使超过 deadline 也绝不升级）；超过 deadline 且仍有未结算租约时转 `unknown_effect_escalated`、记录 `unknown_effect_review_ids`、并将 attempt 转 `Blocked`。

---

## 2. 主要改动文件

| 文件 | 改动摘要 |
|---|---|
| `crates/evoremote-runner/src/client.rs` | 新增 `LeaseView`、`BarrierView`、`ApprovalCreateView`、`LeaseBeginView`、`LeaseSettleView`（`deny_unknown_fields`）及 `create_approval` / `begin_lease` / `settle_lease` |
| `crates/evoremote-runner/src/state.rs` | 新增 `ApprovalTrackingRecord`、`LeaseTrackingRecord`、`BarrierTrackingRecord`、`ApprovalRecoveryReport`；公开 `RunnerStore::now()`（统一使用注入时钟）；新增 persist-first 存储方法与 `reconcile_approvals_and_barriers_on_restart()` |
| `crates/evoremote-runner/src/toolhost.rs` | 新增 `PermissionMode::ControllerEnforced`、`ControllerApprovalConfig`、`ApprovalAnswerDelivery`、`ConsumedApproval`、`LeaseSettlement`；`ensure_effects_allowed()` 冻结副作用；精确 provider-kind 校验；`handle_controller_permission` / `begin_tracked_lease` / `consume_approval_answer` / `settle_active_lease`；时间读取统一改用 `self.store.now()` |
| `crates/evoremote-runner/src/runner.rs` | `RunnerConfig` 增加 `controller_approval: Option<ControllerApprovalConfig>`；`Runner::open` 拒绝 M1/M2 profile 下的本地 `AutoApprove`；接线 `ToolHost::with_controller_approval`；`recover_in_flight` 调用 `reconcile_approvals_on_restart`；`resume_existing` 在有效 pending 审批或 draining 屏障存在时保持 `WaitingApproval`；暴露 `consume_approval_answer` / `settle_active_lease` |
| `crates/evoremote-runner/src/lib.rs` | 导出新增公共类型 |
| `crates/evoremote-runner/tests/security_and_bounds.rs` | 仅补全 `RunnerState` 字面量新增的 3 个空 `Vec` 字段，未改任何旧断言 |
| `crates/evoremote-runner/tests/m2_runner_approval.rs` | 新增 9 个独立集成测试 |

---

## 3. 新增测试清单（`crates/evoremote-runner/tests/m2_runner_approval.rs`）

1. `controller_enforced_auto_approval_runs_lease_begin_and_settle_with_exact_allow_once`：预授予 `terminal` 在 `lease_begin_supported=true` profile 下经 `create_approval` → 精确唯一 `allow_once` → `lease.begin` → `lease.settle(applied)` → 幂等重复 settle 重放一致。
2. `controller_enforced_pending_freezes_side_effects_until_human_answer_and_lease_begin`：`requires_approval` 请求保持 `WaitingApproval`；期间 `fs/write_text_file` 与 `terminal/create` 均被 `approval_waiting_frozen` 拦截；人工作答后经 `consume_approval_answer` + `lease.begin` 恢复 `Running`，随后写入成功并 settle。
3. `controller_enforced_rejects_ambiguous_or_unknown_provider_kinds_and_stays_pending`：多个 `allow_once` 与未知 kind (`allow_sometimes`) 均不自动批准，保持 `WaitingApproval` 且无租约签发。
4. `local_auto_approve_is_forbidden_for_m1_m2_profiles`：`Runner::open` 拒绝 M1/M2 profile 上的 `AutoApprove`；`ToolHost` 路径同样 fail-closed 并落 `rejected:local_auto_approve_forbidden` 审计。
5. `controller_enforced_denied_policy_and_default_profile_fail_closed`：默认 profile (`lease_begin_supported=false`) 不自动批准；显式 `denied` 工具（`network`）被拒并审计。
6. `controller_enforced_revoke_blocks_new_begin_and_allows_active_settle_exception`：撤销 grant 推进 `current_fence` 后，`active` 租约凭不可变 `lease.fence_token` 成功 settle 并排空屏障；撤销后的新/旧 `lease.begin` fail-closed 拒绝。
7. `controller_enforced_unreachable_controller_freezes_locally_without_auto_approve`：Controller 停止后权限请求触发本地冻结（`is_frozen()==true`），返回 `cancelled`，无租约签发。
8. `runner_restart_reconciles_pending_expired_stale_epoch_and_active_lease`：重启后有效 pending 保留且保持 `WaitingApproval`，过期 pending 关闭 `expired`，旧 epoch pending 关闭 `invalid`，过期 `issued` 租约关闭 `expired`，遗留 `active` 租约以不可变 `fence_token` 向 Controller 结算为 `unknown`。
9. `g3_revocation_barrier_restart_recovery_wait_drain_and_timeout_escalation`：G3 屏障三态重启回归——未到期保持 `draining`、已全部 settle 转 `drained`（超过 deadline 亦不升级）、超期未 settle 转 `unknown_effect_escalated` 并阻塞 attempt。

---

## 4. 全量测试结果

- main 基线（任务口径）：202 passed / 0 failed / 1 ignored
- 本分支实测 `cargo test --workspace --no-fail-fast`：**223 passed / 0 failed / 1 ignored**（exit 0，含新增 `m2_runner_approval.rs` 9 个集成测试全部通过）

---

## 5. 变异验证（`/tmp` 副本执行，已清理）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| `m1_disable_waiting_approval_freeze` | `toolhost.rs` 中 `WaitingApproval` 分支改为 `Ok(())` | `controller_enforced_pending_freezes_side_effects_until_human_answer_and_lease_begin` | FAILED (rc=101) |
| `m2_allow_local_auto_approve_on_m2` | `runner.rs` 中 `!cfg.allow_local_auto_approve` 改为 `false` | `local_auto_approve_is_forbidden_for_m1_m2_profiles` | FAILED (rc=101) |
| `m3_disable_restart_expiry_check` | `state.rs` 中 `else if now > expires_at` 改为 `else if false && now > expires_at` | `runner_restart_reconciles_pending_expired_stale_epoch_and_active_lease` | FAILED (rc=101) |
| `m4_disable_barrier_timeout_escalation` | `state.rs` 中 `else if now >= deadline` 改为 `else if false && now >= deadline` | `g3_revocation_barrier_restart_recovery_wait_drain_and_timeout_escalation` | FAILED (rc=101) |

结果：4/4 变异全部检出（`ALL_RED=True`），主工作树源码未受变异影响。

---

## 6. 诚实未验证边界与已知约束

1. **仅本机 macOS 验证**：未在 Linux、mainline 内核、真实容器或 Mars 真机上验证。
2. **Runner 拉取人工作答路由尚未存在于 Controller**：由于本任务严格禁止修改 `crates/evoremote-controller/` 与 `crates/evoremote-protocol/`，当前 `INTERNAL_RUNNER_ROUTES` 无 `GET /internal/runners/{id}/approvals/{approval}` 拉取路由；人工作答通过 `ToolHost::consume_approval_answer` / `Runner::consume_approval_answer` 显式投递消费并完成 `lease.begin`。后续如需 Runner 自主轮询拉取，需在 Controller/protocol 侧补只读查询路由。
3. **真实断网 / 真实 `SIGKILL` 进程崩溃 + 多容器竞态**：当前测试在本机回环 TCP + 重启 `RunnerStore`/`Runner` 实例条件下验证；真实网络分区、内核级断连与 Mars 多实例环境待后续复验。
4. **M2 前 4 项生产 gate**（威胁模型、秘密注入范围、生产网络出口实测、镜像签名/SBOM/漏洞门）仍保持未闭合，不由本交付宣称关闭。
