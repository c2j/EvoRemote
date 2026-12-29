# EvoRemote M2 无人值守硬化——差距审计与实施记录

- 日期：2026-12-28
- 基线：`origin/main` `8f11584`（PR#15 E2 / PR#17 E3 / PR#19 E6-min / PR#20 docs/17 rev 7 / PR#21 M1 审批语义实现），分支 `c2j/unattended-m2`。
- 范围：`docs/14-production-plan.md` §4 M2（审批队列持久化与次日批量作答完善、Runner 崩溃自恢复 attempt 语义、夜间失败安全、M2 前 gate 四项）与 `docs/17-m1-approval-semantics.md` §8 验收门 A1–G6 的真实差距审计；以及本轮可判定代码硬化（带回归测试与变异验证）。
- 纪律：以代码逐行实读为准，逐项标注「已实现/已测（测试名）/真实缺口（文件:行）」，不把设计文档或旧报告当成实现证据；未验证项显式标注。
- 行号基线：`execution.rs` 行号基于 r2 复审修复提交 `f2d9bc1`（在 r1 `5c0a269` 基础上继续修复）；`approval.rs` 本轮未改，行号与 `5c0a269` 一致。

---

## 1. docs/17 §8 验收门 A1–G6 逐条对账

测试位置简写：`controller::unit` = `crates/evoremote-controller/src/approval.rs` 的 `mod tests`；`e2` = `crates/evoremote-controller/tests/e2_controller.rs`；`runner` = `crates/evoremote-runner/tests/*`。测试名均为实读仓库所得。

| # | 结论 | 已实现 / 已测（测试名） | 真实缺口（文件:行） |
|---|---|---|---|
| A1 包内 policy 摘要校验 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`（e2）；`package.rs` 严格解析 + `approval::policy_digest` 重算 | 无 |
| A2 策略收紧与放宽 | 部分实现 | 同 task 旧版本放宽 → `check_policy_widening`（`approval.rs:486-533`），validate 路径调用 `execution.rs:2699`、tighten 路径调用 `execution.rs:7398`；测试 `policy_tighten_widening_version_ordering_revocation_and_ready_abort`（e2） | **缺上级/组织策略上限交集**（docs/17 §3.3 第 5 步）：代码中无服务器侧 policy ceiling 模型，仅比较同一 task 先前版本（grep `ceiling` 0 命中）。「上级策略 denied 被包内声明放宽」无实现/回归 |
| A3 网络边界绑定 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`（e2）；`approval::classify_scope`/validate 网络 profile digest 校验 | M1 profile 默认 `lease_begin_supported=false` 已在 docs/19 §3.4 如实声明；非缺口 |
| A4 grant TTL 强制上限 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`、`grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2）；`approval.rs:183` `validate_policy`、`execution.rs:6931-6954` `issue_grant` 的 `grant_ttl_exceeds_bound`（拒绝分支起于 `:6948`） | 无 |
| A5 有界 JSON 解析 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`（e2）；`parse_strict_value`/`parse_bounded_policy`（`approval.rs:329-418`，1 MiB/深度 32/节点 50000，拒重复键/未知字段） | 无 |
| B1 grant 签发子集 | 已实现/已测 | `grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2）；`validate_grant_scope`（`approval.rs:536`）、`issue_grant` 调用（`execution.rs:6912`） | 无 |
| B2 commit 兑换原子性 | 已实现/已测 | `grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2）；`approval::redeem_grant`（`approval.rs:1414`）、`check_grant_redemption`（`approval.rs:1344`；commit 调用 `execution.rs:3231`，兑换 `execution.rs:3315`） | 无 |
| B3 过期/撤销兑换 | 已实现/已测 | `controller::unit::grant_redemption_priority_transitions_expired_and_rejects_conflicts`；`grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2） | 无 |
| B4 凭据绑定 | 已实现/已测 | `grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`、`policy_tighten_...`（e2）；`old_epoch_fence_chain_rejects_writes_and_guards_unfreeze`（e2） | 无 |
| B5 幂等域 | 已实现/已测 | `controller::unit::idempotency_domain_scopes_fingerprint_retention_and_no_overwrite`；`grant_business_rejections_replay_original_status_code_body_across_restart`、`approval_create_rejection_replays_original_error_across_restart`、`approval_answer_rejection_replays_original_error_across_restart`、`lease_begin_and_settle_rejections_replay_original_errors_across_restart`（e2） | `AuthorityState.idempotency` 清理已接线四处：`Authority::cleanup_idempotency`（`execution.rs:1333-1343`）在 `create_migration`/`reverse_migration`/`commit`/`abort` 调用（`execution.rs:1584,1790,3313,3653`）。但 **M1 审批幂等域清理未接线**：`ApprovalDomain::cleanup_idempotency`（`approval.rs:1051-1057`，30 天 `POLICY_DIGEST_RETENTION_MS`）在 `execution.rs` 从未调用（仅 `approval.rs:2769-2777` 单测调用），终态后 30 天保留清理是真实缺口 |
| C1 范围内自动通过 | Controller 已实现/已测；端到端未闭合 | `runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`（e2）；`controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement` | **Runner toolhost 未接线**：`crates/evoremote-runner/src/toolhost.rs:764-807` 仍为本地 `AutoApprove`，未调用 Controller 审批/租约路由（docs/19 §3.4 已声明） |
| C2 provider-kind 精确集与歧义 | 已实现/已测 | `controller::unit::option_selection_requires_exactly_one_known_allow_once_and_unique_ids`；`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`（e2） | 无（Controller 侧）；Runner 本地 AutoApprove 仍存在（见 C1） |
| C3 执行租约 begin/撤销顺序与 settle 例外 | 已实现/已测 | `controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement`、`concurrent_begin_revoke_expire_settle_invariants_16_threads_1200_rounds`；`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`（e2） | 无（Controller 侧） |
| C4 fail-closed profile 准入 | 已实现/已测 | `profile_fail_closed_pending_queue_restart_and_approval_expiry`（e2）；默认 profile `lease_begin_supported=false` | 无 |
| D1 范围外排队 | 部分实现（有界 FIFO） | `profile_fail_closed_pending_queue_restart_and_approval_expiry`（e2，pending 跨 Controller 重启保留）；`Runner RuntimeState::WaitingApproval` 转换表（`crates/evoremote-runner/src/runtime.rs`）；同 attempt 未关闭 pending 上限 16 fail-closed（§3.1，`approval_queue_cap_fails_closed_and_rejection_replays_idempotently`、`legacy_pending_records_count_toward_approval_queue_cap`、`approval_expired_request_injection_rejected_without_persistent_growth`） | **docs/17 §6 单活跃语义未实现**：仍允许多条 pending 排队（既有测试依赖），未限制为「同一 attempt 仅一个活跃 ApprovalRecord/执行租约」；本轮仅以**有界 FIFO 上限 16 + 超限 fail-closed 审计拒绝**闭合无界增长。`issue_lease` 仍只拒绝 `Active` 租约（`approval.rs:1452-1462`、`active_lease_for_attempt` `approval.rs:1059-1071`），不拒绝 `Issued` 并存 |
| D2 离线/过期 | 已实现/已测 | `profile_fail_closed_pending_queue_restart_and_approval_expiry`（e2：answer 过期、sweep 关单、事件/审计/不自动批准）；启动对账（§3.2）在 `open_with_clock`（`execution.rs:735-793`）调用 `reconcile_pending_approvals_on_open`（`execution.rs:606-733`）关闭过期/失效 pending | 仅启动对账 + answer/sweep 触发关闭，无后台定时轮询；审批幂等域 30 天清理另见 B5 |
| E1 迟到作答 | 基本实现（含显式状态门） | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`、`approvals_reject_stale_expired_and_unknown_answers_and_are_audited`、`answer_rejects_reconciled_invalid_state_without_mutating_record`（e2）；非 pending 状态显式拒绝 §3.4 | 仅 legacy 无 policy 路径（`execution.rs:4992-5097`）缺少 fingerprint_changed 与当前 grant_version 检查；M1 包强制含 approval_policy，故非 M1 路径主缺口，但需如实记录 |
| E2 多选项保真 | 已实现/已测 | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`（e2）；`options` 原样保存 `execution.rs:4212` 起 `create_approval` 与 answer 路径 | 无 |
| E3 策略收紧运行期裁决 | 已实现/已测 | `policy_tighten_widening_version_ordering_revocation_and_ready_abort`（e2）；`approval::revoke_grants_for_migration`（`approval.rs:2042`） | 无（Controller 侧） |
| E4 显式策略拒绝结构化区分 | 已实现/已测 | `explicit_policy_denial_structured_disabled_distinguished_from_generic_task_disabled`（e2） | 无 |
| F1 秘密与边界 | 已实现/已测 | `package_upload_and_validate_pipeline_categories_and_registry`（e2，`mutation=true` 422 `host_invoke_gated`）；审批 DTO 无秘密字段 | 无 |
| F2 C 条件纪律 | 文档与证据边界已声明 | docs/19 §5.1 明确 E5 UI 未对 M1 Controller 新鲜实跑、docs/14 §0 C 条件不得以排队充当通过 | **端到端真实任务留证未取得**（E5 UI 边界 + Runner toolhost 未接线） |
| G1 并发排序与变异 | 已实现/已测 | `controller::unit::concurrent_begin_revoke_expire_settle_invariants_16_threads_1200_rounds`（16×1200）；docs/19 §3.3 m1–m6 变异已归档 | 无 |
| G2 fence 单调与 settle 例外 | 已实现/已测 | `controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement`、并发单测；m1 变异已归档 | 无 |
| G3 active outstanding 屏障 | 部分实现 | `controller::unit::timeout_escalation_creates_unknown_effect_review_and_settled_is_never_escalated`；`runtime_auto_...`（e2） | 屏障持久化字段为 `ApprovalDomain.barriers`（`approval.rs:856`，元素类型 `RevocationBarrier` 定义于 `approval.rs:764`，状态随 Authority 序列化落盘）；**重启后恢复屏障并继续等待/超时的直接回归**未见（docs/17 §4.6「崩溃重启后从持久记录恢复屏障并继续等待/超时升级」）；仅随状态文件整体载入 |
| G4 TTL 与过期竞态 | 已实现/已测 | `controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement`、`timeout_escalation_...`；`runtime_auto_...`（e2） | 无 |
| G5 Runner 崩溃/重启与结算幂等 | Controller 侧已实现/已测；Runner 侧未接线 | `controller::unit::timeout_escalation_creates_unknown_effect_review_and_settled_is_never_escalated`、并发单测；`lease_begin_and_settle_rejections_replay_original_errors_across_restart`（e2） | Runner 重启后不基于本地内存重建审批/租约、未 settle 到期转未知效果复核、审批路由接线未实现（toolhost 未接线；`runner/tests/m1_restart_probe.rs` 覆盖迁移 epoch/fence，不覆盖 lease 审批结算） |
| G6 人工作答/租约绑定 | 已实现/已测 | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`（e2）；`answer_approval_with_key`（`execution.rs:4900-5490`） | 无（Controller 侧；Runner apply 前 begin 同 C1 未接线） |

### 1.1 审批队列持久化与次日批量作答（docs/14 §4 M2 第 1 项）专项差距

| 项 | 现状 | 缺口（文件:行） |
|---|---|---|
| pending 持久化 | 是：`AuthorityState.approvals` 随状态文件原子落盘（`execution.rs:527`，persist-first `commit_state` `execution.rs:829-849`）；`profile_fail_closed_pending_queue_restart_and_approval_expiry` 验证跨重启保留 | 无 |
| 同 attempt 活跃上限/串行排队 | 部分实现（§3.1）：有界 FIFO 上限 16 条未关闭 pending/attempt，超限 fail-closed `409 approval_queue_full` 并落拒绝审计/幂等拒绝；**非** docs/17 §6 的单活跃 ApprovalRecord | 单活跃语义未实现（既有测试依赖同 attempt 多条排队）；`issue_lease` 仍只拒绝 `Active` 租约（`approval.rs:1452-1462`）；有界上限见 `execution.rs:52-58,4343-4393` |
| 跨重启对账（过期/终止/旧 epoch fencing 关闭，不复活） | 已实现/已测（§3.2）：`open_with_clock`（`execution.rs:735-793`）载入后、提交前调用 `reconcile_pending_approvals_on_open`（`execution.rs:606-733`），按任务迁移与 executing owner/epoch 匹配，关闭 missing/aborted/non-executing/stale/expired 并审计；reverse 未提交窗口保留合法 forward pending | 无后台定时对账；具体分支与回归见 §3.2 |
| 次日批量作答 | 单条作答路由 `POST /v1/tasks/{id}/approvals/{approval}/answer`（`daemon.rs:47, 953-968`），幂等/迟到拒绝已有测试 | **无队列查询/批量路由**：`EXTERNAL_ROUTES`（`daemon.rs:32-56`）无 pending 队列列表或批量作答接口；逐条调用可行，但「按 task/attempt 列出 pending 队列」「多作答逐条独立验证原子提交」的批量语义未实现、无回归 |
| 已终止/新 epoch fencing 不复活 | 作答时检查 `Aborted`/stale_epoch/stale_attempt/显式非 pending 状态（§3.4），拒绝并落审计；重启对账将 Aborted 迁移的 pending 关闭为 `revoked`（`migration_aborted`）、将新 epoch 提交后的旧 pending 关闭为 `invalid`（`stale_attempt_or_epoch`）并审计 | 未作答且仍有效的 pending 按设计跨重启保留；终止/新 epoch 情形已由启动对账关闭（§3.2 有回归） |

### 1.2 Runner 崩溃自恢复（attempt 语义）

- 已实现/已测：严格运行期状态转换表（`crates/evoremote-runner/src/runtime.rs`；`runtime_and_lock.rs::runtime_transition_table_is_exhaustive_and_strict`、`transitions_are_persisted_audited_and_illegal_transitions_leave_state_unchanged`）；持久化失败锁存 blocked 且内存/磁盘不变（`runtime_and_lock.rs::persist_failure_latches_store_blocked_and_leaves_memory_and_disk_unchanged`）；attempt 完成重放不产生新副作用（`lifecycle.rs::completed_attempt_replays_already_completed_without_new_effects_or_events`）；Controller 失联冻结/reconcile 权威 epoch（`freeze_reconcile.rs` 2 个测试、`e2` `acceptance_4_controller_failure_freezes_runner_and_verifies_cancel_and_recovery`）；重启未知效果不重放（`unknown_effect.rs` 3 个测试）；杀进程/重启三形态（`m1_restart_probe.rs` 5 个测试，docs/19 §4）。
- 真实缺口：Runner 重启后审批/租约恢复与 `lease.settle` 路径未接线到 toolhost（与 §1 C1/G5 同一缺口，G5）；无「Runner 进程重启后 active 审批租约补 settle/未知效果升级」的 Runner 端回归。不把 Controller 侧租约测试等同于 Runner 端到端恢复。

### 1.3 夜间失败安全（docs/01 §10.3）

- 已实现/已测：Controller 所有变更走候选状态克隆 + `commit_state`（`execution.rs:829-849`），持久化失败回滚内存、锁存 `blocked`、返回 `service_blocked`/`persistence_failed` 不假装成功；测试 `failure_semantic_persistence_failure_rolls_back_and_blocks_explicitly`、`approval_create_persistence_failure_does_not_queue_or_fake_success`（e2，§3.3 补齐审批创建路径命名回归）。Runner 持久化失败锁存、状态大小上限先拒绝再落盘（`runtime_and_lock.rs::persist_failure_...`、`security_and_bounds.rs::state_total_size_limit_rejects_growth_before_disk_or_memory_mutation`）。断网/控制面失联 10 秒冻结与拒绝记录（`acceptance_4_...`，e2）。
- 真实缺口/未验证：
  1. **磁盘满（ENOSPC）未真实仿真**：现有持久化失败注入非 ENOSPC 文件系统满盘；无服务端剩余空间预检/配额门（docs/14 R7 缓解「预检配额 + 显式阻塞 + 次日可见告警队列」未实现，告警队列不存在）。
  2. **审计不丢的边界**：审计与权威状态同文件同事务落盘；落盘失败时该次拒绝/失败审计只存在于被丢弃的候选，**不落盘**（`commit_state` 失败路径不保留审计），只有内存 `blocked` 状态与后续 `service_blocked` 响应；无独立 out-of-band 失败日志/告警。docs/01 §10.3「无法可靠记录时对外暴露服务故障」由 `service_blocked` 满足，但「不丢审计」在磁盘满时并不成立，如实记录为未闭合项。

### 1.4 M2 前 gate 四项（docs/14 §4 M2，自 M1 隔离实验转生产前必须闭合）

| Gate | 已有材料 | 状态 | 未闭合/需后续梯队 |
|---|---|---|---|
| ① docs/01 §10.2 威胁模型定稿 | docs/01 §10.2 原则要求；docs/18 §1.2 首 profile 信任模型/残余风险（仅隔离实验范围）；docs/14 §4 选项 b 隔离声明 | **未闭合** | 生产威胁模型需逐项覆盖用户代码/Agent/插件/MCP/镜像构建者/Runner/控制面信任等级、容器逃逸、跨租户、包污染、网络出口、供应链、秘密泄漏；仓库无定稿文档；容器隔离（gVisor/Kata 等）未评估实测 |
| ② 秘密注入范围核定 | docs/12 A 线 EvoBuddy #78 secrets 平台语义 + Mars gnome-keyring 实机对照；docs/14 M1 受限凭据声明；`docs/17` 审批 DTO 不含秘密 | **未闭合** | 无生产秘密注入范围核定文档（哪些 ref 可注入、任务级授权/生命周期/吊销/审计）；Runner/容器端 secret ref 解析与注入代码未实现（仅 docs/12 语义参照）；M2 需核定并接产品 |
| ③ 网络出口策略实测 | docs/18 rev 7 两阶段探针方案；`experiments/m1/egress-whitelist/probe_egress.py`、`whitelist.m1-isolated.json`；`experiments/m1/results/egress/container/**`：阶段 1 `pending_evidence`、阶段 2 `overall=pass` exit 0（28 用例：4 allow/DNS + 24 deny，schema v3 双哈希/真实窗口/活体环境重观测/容器外强制点证据） | **部分闭合** | 仅隔离容器 + 隔离外部强制点，**非 Mars 真机/生产网络实测**；docs/18 §1.2/§2.3 残余风险（透明代理/DNS 隧道/ICMPv6/同 IP/CDN 等）未关闭；生产出口强制点与部署核查未完成 |
| ④ 镜像来源固定（签名/SBOM/漏洞门） | docs/09 §1 `evoremote-rust:bookworm` digest 固定先例；docs/14 缺口 5/M1 profile 要求固定 `image_digest`；docs/01 §4 列镜像来源与 SBOM/签名/漏洞检查为生产要求 | **未闭合** | 仅 digest 固定（内容寻址）；**无镜像签名校验、无 SBOM 生成/归档、无漏洞扫描门禁代码或证据**；profile `opencode-v1` 产品化未落地（docs/14 M1 profile 冒烟先行项之外） |

结论：M2 前 gate 四项**全部未闭合**（③仅有隔离环境实测材料，④仅有 digest 固定先例），不得宣称 M2 gate 通过；本任务只闭合可判定的 Controller 侧代码缺口并在 §3 记录，不伪造 gate 证据。

---

## 2. 本轮实施范围与边界

- 不碰 `handback.rs` / `reverse.rs` / `production.rs` / `handback_coordinator.rs`（并行线领地）。
- 不改 `evoremote-protocol` wire schema。
- 不改 E2/E3/E6-min 语义；不修改 EvoBuddy 仓。
- 实施项（按真实缺口、可测、无并行线冲突选取）：
  - **B-1 有界 FIFO 审批队列（上限 16）**：同一 attempt 的未关闭 pending 审批记录（`state == "pending"` 或 legacy `state == None && answered_option == None`，含已过期但尚未关闭者）达到 16 时，新 `create_approval` fail-closed 拒绝 `409 approval_queue_full` 并落拒绝审计/幂等拒绝记录；不自动批准；过期额度只在 sweep/重启对账/作答等真实关闭后释放；`expires_at_unix_ms <= now` 的请求直接 `400 invalid_expires_at` 拒绝且不新增记录。该设计**偏离 docs/17 §6 的单活跃 ApprovalRecord 语义**：既有回归依赖同 attempt 多条排队与逐条作答，故保留多条排队但施加有界 FIFO 上限（§3.1）。
  - **B-2 Controller 启动对账**：`Authority::open_with_clock` 载入权威状态后、提交前，对未关闭 pending 审批按任务迁移与 executing owner/epoch 对账：缺迁移 → `invalid/task_migration_missing`；迁移 `Aborted` → `revoked/migration_aborted`（优先级先于非执行）；无 executing 迁移 → `invalid/migration_not_executing`；executing 迁移 owner attempt/epoch 不匹配 → `invalid/stale_attempt_or_epoch`；已过期 → `expired/expired`；仍有效 → 保持 pending。不假设 `migrations.last()` 是归属迁移，reverse 未提交窗口不误关合法 forward pending；逐条落审计并原子持久化；不自动批准、不执行工具（§3.2）。
  - **B-3 夜间失败安全回归**：补审批创建路径持久化失败（记录不落盘、不产生 pending 状态、返回错误并锁存 blocked）的回归测试（§3.3）。
  - **E1 补齐**：`answer_approval_with_key` 对非 pending / 非 legacy pending 状态显式拒绝（`409 approval_rejected` + reason `invalid_state`），不改变既有迟到/撤销/过期/disabled/undeclared/幂等重放语义（§3.4）。
- 每项配回归测试；变异验证记录见 §3.5（源文件已还原并校验 SHA-256）。

## 3. 实施记录

### 3.1 B-1 审批队列有界 FIFO 上限 fail-closed（首轮 `efc0f52`，r1 修复 `5c0a269`）

- 实现：
  - `MAX_ACTIVE_PENDING_APPROVALS_PER_ATTEMPT = 16`（`execution.rs:52-58`，注释明确上限针对未关闭 pending，过期不释放额度）；`approval_is_unresolved_pending`（`execution.rs:439-446`）统一定义未关闭 pending（`state == "pending"` 或 legacy `state == None && answered_option == None`）。
  - `create_approval` 在创建前校验 `expires_at_unix_ms <= now`：返回 `400 invalid_expires_at`（details `reason=expires_at_not_in_future`、`expires_at_unix_ms`、`now`），落 `create_approval` 拒绝审计，并按幂等域持久化拒绝结果（同 key 同 body 重放原错误、不重复审计/不新增记录）；legacy 无 policy 路径也落拒绝审计（`execution.rs:4306-4342`）。
  - 队列上限统计同 tenant/task/attempt 下全部 `approval_is_unresolved_pending` 记录（含 legacy 与已过期未关闭），达到 16 时拒绝 `409 approval_queue_full`（顶层 code 与 details `reason` 均为 `approval_queue_full`，details 含 `active_pending=16`、`max_active_pending=16`），不新增记录、不自动批准，落 `create_approval` 拒绝审计并持久化幂等拒绝（`execution.rs:4343-4393`；重放同 key 同 body 返回原 409 且不重复审计）。
  - `sweep_lease_timeouts` 的过期关闭过滤改用 `approval_is_unresolved_pending`，因此 legacy 过期 pending 也会被真实关闭为 `expired`（`execution.rs:8036-8054`）；quota 仅在 sweep/启动对账/作答真正关闭记录后释放。
  - 语义偏离说明：未实现 docs/17 §6「同一 attempt 仅允许一个活跃 ApprovalRecord」；既有 `runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`、`human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding` 依赖同 attempt 多条排队与后续作答，本轮不改其语义，采用有界 FIFO 16 fail-closed 闭合无界增长缺口。
- 回归（e2，`tests/e2_controller.rs`）：
  - `approval_queue_cap_fails_closed_and_rejection_replays_idempotently`（`:8020`）：16 条排队成功；第 17 条 409 + 审计 + 无记录；同 key 重放原 409 且审计不增；过期后未关闭仍占额度（`active_pending=16`，仍 409、无新记录）；调用 `lease_sweep_req` 真实关闭 16 条 `expired` 后新请求才成功。
  - `approval_expired_request_injection_rejected_without_persistent_growth`（`:8663`）：20 次 `expires_at = now - 1` 创建全部 `400 invalid_expires_at`，无 `ApprovalRecord` 增长，落 `rejected:invalid_expires_at` 审计；同 key 重放响应一致且不新增审计；合法未来过期时间仍成功。
  - `legacy_pending_records_count_toward_approval_queue_cap`（`:8746`）：经状态文件注入 1 条 legacy `state=None` 未关闭记录 + 15 条显式 pending，共 16 占满额度，新请求 409 `approval_queue_full`、无记录增长。

### 3.2 B-2 Controller 启动对账（B-1 reverse 窗口修复，commit `efc0f52` / `5c0a269`）

- 实现：`Authority::open_with_clock`（`execution.rs:735-793`）在载入权威状态、轮换 incarnation 后、提交前调用 `reconcile_pending_approvals_on_open(&mut state, startup_now)`（`execution.rs:606-733`），其 executing 迁移选择抽为共享 helper `Authority::executing_task_index`（`execution.rs:1220-1248`），与作答路径共用（§3.4）。逐条处理未关闭 pending（`approval_is_unresolved_pending`，含 legacy `state=None && answered_option=None`）：
  1. 该任务无迁移 → 关闭 `invalid`（`task_migration_missing`，无迁移事件）。
  2. 收集该任务全部迁移，选出阶段为 `Committed/Resumed` 的 executing 迁移中 `(owner.execution_epoch, index)` 最大者；**不假设 `migrations.last()` 属于该审批**。reverse 迁移处于 `Preparing/Quiescing/Exporting/Validating/Ready/SourceReleased`（尚未提交）时不会取代 forward executing 迁移；reverse commit 后新迁移进入 `Committed/Resumed` 且 epoch 更高，旧审批随 owner/epoch 不匹配被 fencing。
  3. 无 executing 迁移时：任一迁移为 `Aborted` → 按最近 Aborted 迁移关闭 `revoked`（`migration_aborted`），**Aborted 优先于非执行**；否则关闭 `invalid`（`migration_not_executing`，引用最近任务迁移）。
  4. 有 executing 迁移且其 owner `attempt_id/execution_epoch` 与审批记录不匹配 → 关闭 `invalid`（`stale_attempt_or_epoch`，优先于过期）。
  5. `now > expires_at_unix_ms` → 关闭 `expired`（`expired`）。
  6. 仍有效 → 保持 pending 不变（不丢失队列）。
  关闭时写 `state` 与 `decision_kind`（`expired` 或 `rejected`）；审计 actor 为 `authority.restart_reconcile`、operation 为 `approval_reconcile`（`execution.rs:702-713`，detail 含 approval_id/关闭状态/原因）；有归属迁移时落 `approval_reconciled` 事件（`:714-731`）；全部变更随 `commit_state` 原子落盘（失败则 open 失败，不假装成功）；不自动批准、不签发租约、不执行工具。
- 回归（e2）：
  - `controller_restart_reconciles_pending_approvals_expired_and_fenced`（`:8132`）：过期 pending 重启后 `expired` + 审计/事件 + 迟到作答 `expired`；reverse commit 新 epoch 3 后旧 pending 重启关闭 `invalid` + 审计 `stale_attempt_or_epoch` + 旧 epoch 作答 `stale_epoch`（reason 先于状态门）+ 状态保持 `invalid` 不复活。
  - `controller_restart_preserves_pending_during_reverse_preparing_window`（`:8350`）：pending → reverse 迁移进入 `preparing` → 重启，forward pending 保持 `pending`、无 reconcile 审计/事件（B-1 回归）。
  - `controller_restart_preserves_pending_through_reverse_ready_and_source_released_then_fences_on_commit`（`:8408`）：reverse 连续推进至 `ready`、`source_released`，两次重启均保留 pending；reverse commit 后重启旧 pending 关闭 `invalid` + 审计 `stale_attempt_or_epoch` + 迟到作答 `stale_epoch`。
  - `controller_restart_reconcile_covers_aborted_missing_non_executing_and_legacy_pending`（`:8511`）：注入 pending 覆盖 `Aborted`→`revoked`/`migration_aborted`、仅 `Preparing`（非执行）→`invalid`/`migration_not_executing`、无任务迁移→`invalid`/`task_migration_missing`、legacy `state=None` 未过期保留 pending（无审计）、legacy 过期→`expired`/`expired`；逐条断言 `authority.restart_reconcile`/`approval_reconcile` 审计与 `approval_reconciled` 事件。

### 3.3 B-3 夜间持久化失败回归（commit `efc0f52`）

- 实现：复用既有 persist-first `commit_state`（`execution.rs:829-849`），无需改代码路径；补齐审批创建路径的命名回归。
- 回归：`approval_create_persistence_failure_does_not_queue_or_fake_success`（e2 `:8257`；状态文件替换为目录注入持久化失败：返回 `503 persistence_failed` + `authoritative_state_required=true` + `details.blocked=true`；重试 `503 service_blocked`；恢复持久化文件并重启后无 `pf-approval` 记录、无 `approval_requested` 事件、无对应 create_approval 审计，未进入 WaitingApproval/未假装成功）。

### 3.4 E1 作答迁移选择与显式非 pending/非执行状态门（r1 `5c0a269`，r2 `f2d9bc1`）

- 迁移/策略选择（r2 Major-1 修复）：`Authority::executing_task_index`（`execution.rs:1220-1248`）统一选取任务的当前 executing 迁移——`Committed`/`Resumed` 中 `(owner.execution_epoch, index)` 最大者；启动对账（§3.2）与作答路径 `answer_approval_with_key`（`execution.rs:4900-5490`）共用该 helper。作答路径不再按 `latest_task_index` 决定归属/策略：reverse 迁移在 `Preparing..SourceReleased`（未提交）期间 forward 仍为 executing，M1 pending 继续按 forward 迁移的 `policy_for` 走正常 M1 路径（校验指纹/选项/租约规则，成功写 `state="approved"`/`decision_kind="human_answered"` 并签发绑定 forward `migration_id` 的 lease）；reverse commit 后新 epoch 的 reverse 迁移成为 executing，旧 epoch pending 作答按既有语义拒绝 `stale_epoch`。若任务无 executing 迁移（如仅 Preparing/Aborted），作答不落入 legacy 成功分支，按 `already_answered`/`revoked`/`expired`/`stale_*` 既有 reason 或 `invalid_state` 显式拒绝。
- 政策路径（policy some）：保留既有 reason 判定顺序（answered_option→`already_answered`、revoked grant/migration→`revoked`、过期→`expired`、stale epoch/attempt、fingerprint/grant_version、unknown_option），保留 disabled/undeclared 拒绝语义；随后在选项/租约签发前显式要求 `executing` 为真且记录为 `state == "pending"` 或 legacy `state == None && answered_option == None`，否则 `409 approval_rejected`（`details.reason=invalid_state`、`details.details.state=<原状态>`），候选状态仅写入拒绝审计/幂等拒绝记录后提交，审批记录状态不变、不签发租约（`execution.rs:5299-5324`）。
- legacy 无 policy 路径（r2 Minor-1 修复，`execution.rs:4992-5097`）保持既有 reason 优先级：`already_answered` → `revoked`（记录 `state="revoked"` 或迁移 `Aborted`）→ `expired`（先于状态门；写回 `expired` 仅在记录 `state` 为 None/pending，保留 invalid/revoked 等已关闭状态）→ 其他非 pending 记录 `invalid_state`（`details.details.state`）→ `stale_epoch`/`stale_attempt`/`stale_grant_version`/`unknown_option` → 无 executing 迁移时 `invalid_state`。对账关闭为 `expired` 的 legacy 记录作答返回 `expired`，`state="revoked"` 返回 `revoked`，`state="invalid"` 返回 `invalid_state`；真正无 policy 的 live legacy `state=None` 记录仍可按既有 legacy 形状作答成功（返回 `{approval_id, answered, option_id}`，不签发 lease）。legacy 状态门分支位于 `execution.rs:5008-5009`（reason 链 `5002-5026`）。
- 幂等重放：同一 answer key/body 重放返回原 `invalid_state` 等错误，不新增审计、状态保持。
- 回归（e2）：`answer_rejects_reconciled_invalid_state_without_mutating_record`（`:8818`，policy 路径注入 invalid）；`answer_in_reverse_preparing_window_uses_forward_policy_same_process_and_after_restart`（`:8910`，pending → reverse Preparing → 同进程与重启后作答均返回 200 M1 形状、`state=approved`、`decision_kind=human_answered`、lease 绑定 forward、无 `pending && answered_option!=None` 矛盾记录）；`answer_in_reverse_ready_window_uses_forward_policy_then_reverse_commit_rejects_stale_epoch`（`:9041`，reverse 经 validate 到 Ready 且自身已有 policy 时作答仍绑定 forward M1 路径，reverse commit 新 epoch 3 后旧 pending 作答仍 `stale_epoch`）；`legacy_answer_state_gate_preserves_expired_revoked_invalid_and_legacy_success`（`:9158`，移除 forward policy 后注入 legacy invalid/revoked/invalid+past/expired 对账/expired 作答/live：分别返回 `invalid_state`/`revoked`/`expired`/`expired`/legacy 成功，无 lease、状态不被错误写回）。既有 `approvals_reject_stale_expired_and_unknown_answers_and_are_audited`、`human_answer_matrix_...`、`runtime_auto_...`、`controller_restart_reconciles_pending_approvals_expired_and_fenced` 等全量通过，证明 `already_answered`/`revoked`/`expired`/`disabled`/`undeclared`/`stale_epoch` 等语义及 answered 幂等重放未回退。

### 3.5 变异验证（源文件已还原并校验 SHA-256）

- 源文件 `crates/evoremote-controller/src/execution.rs` 变异前/还原后 SHA-256 均为 `7ee48c36f77e236d41912a56313bf0f5f867517bf34247ce82d0186c773c2589`（`cp` 备份还原后核对，工作树无残留变异；`e2_controller.rs` SHA-256 `490bbde4c59a561f447d20e3cac74be3c3e941429c4f3cce21f2c8fceab1fbb5`）。

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| m1 禁用队列上限 | `if false && active_pending >= MAX_ACTIVE_PENDING_APPROVALS_PER_ATTEMPT` | `approval_queue_cap_fails_closed_and_rejection_replays_idempotently`、`legacy_pending_records_count_toward_approval_queue_cap` | 两者均 FAILED（第 17 条返回 200 pending 而非 409） |
| m2 禁用启动对账 | 以 `if false { ... }` 跳过 `reconcile_pending_approvals_on_open` 调用 | `controller_restart_reconciles_pending_approvals_expired_and_fenced`、`controller_restart_reconcile_covers_aborted_missing_non_executing_and_legacy_pending` | 两者均 FAILED（过期仍 pending；aborted 仍 pending 而非 revoked） |
| m3 禁用过期注入校验 | `if false && body.expires_at_unix_ms <= now` | `approval_expired_request_injection_rejected_without_persistent_growth` | FAILED（第 1 条过去过期请求返回 200 pending 而非 400） |
| m4 恢复按最后迁移判定 | 在选取 executing 迁移前，若 `task_migrations.last()` 非 Committed/Resumed/Aborted 则直接关闭 `invalid/migration_not_executing` | `controller_restart_preserves_pending_during_reverse_preparing_window` | FAILED（reverse Preparing 时 forward pending 被误关为 invalid） |
| m5a 禁用 policy 路径作答状态门 | policy 路径状态门条件改为 `if false`（不改变 legacy） | `answer_rejects_reconciled_invalid_state_without_mutating_record` | FAILED（注入 invalid 记录被作答成功并签发租约，返回 200） |
| m5b 仅禁用 legacy 状态门 | legacy reason 链的 `else if approval_state.is_some_and(\|state\| state != "pending")` 改为 `else if false && ...` | `legacy_answer_state_gate_preserves_expired_revoked_invalid_and_legacy_success` | FAILED（注入 legacy `state="invalid"` 记录返回 200 legacy 形状而非 409 `invalid_state`） |
| m6 回退作答迁移选择（Major-1） | 作答路径 `executing_index` 改为 `Some(fallback_index)`（等价改用 `latest_task_index`） | `answer_in_reverse_preparing_window_uses_forward_policy_same_process_and_after_restart`、`answer_in_reverse_ready_window_uses_forward_policy_then_reverse_commit_rejects_stale_epoch` | 两者均 FAILED（Preparing：返回无 `state`/`lease` 的 legacy 200 假成功；Ready：lease 绑定 reverse `migration_id` 而非 forward） |

- 首轮实现（`efc0f52`）的历史变异（m1 禁上限、m2 禁对账调用、m3 禁对账过期分支、m4 禁 stale epoch 分支）见提交 `64781d6` 记录；以上 m1–m5a 为 r1 修复后针对 `5c0a269` 复跑，m5b 与 m6 为 r2 修复后针对 `f2d9bc1` 复跑并已还原（代码文件 SHA-256 与提交一致，`git status` 无残留变异）。

### 3.6 全量测试

- `origin/main` `8f11584` 基线：`cargo test --workspace --no-fail-fast` = 164 passed / 0 failed / 1 ignored（首轮开工实测）。
- r1 复审前 `64781d6`：167 passed / 0 failed / 1 ignored（e2 35 → 38）。
- r1 修复后 `5c0a269`：`cargo test --workspace --no-fail-fast` = **173 passed / 0 failed / 1 ignored**（e2 38 → 44，新增 6 个测试：`controller_restart_preserves_pending_during_reverse_preparing_window`、`controller_restart_preserves_pending_through_reverse_ready_and_source_released_then_fences_on_commit`、`controller_restart_reconcile_covers_aborted_missing_non_executing_and_legacy_pending`、`approval_expired_request_injection_rejected_without_persistent_growth`、`legacy_pending_records_count_toward_approval_queue_cap`、`answer_rejects_reconciled_invalid_state_without_mutating_record`；并强化既有 `approval_queue_cap_fails_closed_and_rejection_replays_idempotently`）。
- r2 复审修复后 `f2d9bc1`：`cargo test --workspace --no-fail-fast` = **176 passed / 0 failed / 1 ignored**（e2 44 → 47，新增 3 个测试：`answer_in_reverse_preparing_window_uses_forward_policy_same_process_and_after_restart`、`answer_in_reverse_ready_window_uses_forward_policy_then_reverse_commit_rejects_stale_epoch`、`legacy_answer_state_gate_preserves_expired_revoked_invalid_and_legacy_success`；仅追加新断言与测试，不弱化既有断言）。
- 边界遵守：未触碰 `handback.rs` / `reverse.rs` / `production.rs` / `handback_coordinator.rs`；未改 `evoremote-protocol` wire schema；未改 E2/E3/E6-min 语义；未改 Runner/EvoBuddy 仓。

### 3.7 提交与最终核对

本地提交序列（实际 hash，中性记录；不声明远端状态）：

- `61130a2` docs(21): M2 unattended hardening gap audit
- `efc0f52` feat(m2): bound approval queue, reconcile pending approvals on restart, and cover persist failure
- `64781d6` docs(21): record M2 hardening implementation and mutations
- `5c0a269` fix(m2): r1 review fixes for reconcile fencing, queue bounds, and answer gate
- `f2d9bc1` fix(m2): r2 answer migration selection and legacy state-gate ordering
- 本记录修订提交：紧接 `f2d9bc1` 的 docs(21) 提交（记录 r2 复审全部修复与证据）

提交后核对 `git status` 干净，工作树仅包含上述已提交变更。

## 4. 未验证项与遗留

- 上述 M2 前 gate 四项均未闭合（§1.4）。
- 上级策略 ceiling 交集（A2）、pending 队列查询/批量作答路由、Runner toolhost 审批/租约接线、Runner 重启审批恢复、G3 屏障重启恢复直接回归、磁盘 ENOSPC/告警队列、持久化失败独立审计通道，均保留为后续项。
- 队列上限仅约束同 attempt 未关闭 pending 记录数（含过期未关闭与 legacy `state=None`，上限 16，超限 409 `approval_queue_full`）；未实现 docs/17 §6 单活跃 ApprovalRecord，`issue_lease` 仍只拒绝 `Active` 租约（`Issued` 并存为既有测试语义，未改）。`approval.rs:1051-1057` 的 `ApprovalDomain::cleanup_idempotency` 30 天清理仍未在 `execution.rs` 接线。
- 本任务不宣称 Runner 端到端 TOCTOU 闭合或真实夜间实跑 C 条件达成。
