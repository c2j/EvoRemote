# EvoRemote M2 无人值守硬化——差距审计与实施记录

- 日期：2026-12-28
- 基线：`origin/main` `8f11584`（PR#15 E2 / PR#17 E3 / PR#19 E6-min / PR#20 docs/17 rev 7 / PR#21 M1 审批语义实现），分支 `c2j/unattended-m2`。
- 范围：`docs/14-production-plan.md` §4 M2（审批队列持久化与次日批量作答完善、Runner 崩溃自恢复 attempt 语义、夜间失败安全、M2 前 gate 四项）与 `docs/17-m1-approval-semantics.md` §8 验收门 A1–G6 的真实差距审计；以及本轮可判定代码硬化（带回归测试与变异验证）。
- 纪律：以代码逐行实读为准，逐项标注「已实现/已测（测试名）/真实缺口（文件:行）」，不把设计文档或旧报告当成实现证据；未验证项显式标注。

---

## 1. docs/17 §8 验收门 A1–G6 逐条对账

测试位置简写：`controller::unit` = `crates/evoremote-controller/src/approval.rs` 的 `mod tests`；`e2` = `crates/evoremote-controller/tests/e2_controller.rs`；`runner` = `crates/evoremote-runner/tests/*`。测试名均为实读仓库所得。

| # | 结论 | 已实现 / 已测（测试名） | 真实缺口（文件:行） |
|---|---|---|---|
| A1 包内 policy 摘要校验 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`（e2）；`package.rs` 严格解析 + `approval::policy_digest` 重算 | 无 |
| A2 策略收紧与放宽 | 部分实现 | 同 task 旧版本放宽 → `check_policy_widening`（`approval.rs:486-533`），validate/ tighten 调用在 `execution.rs:2501-2525, 7017-7040`；测试 `policy_tighten_widening_version_ordering_revocation_and_ready_abort`（e2） | **缺上级/组织策略上限交集**（docs/17 §3.3 第 5 步）：代码中无服务器侧 policy ceiling 模型，仅比较同一 task 先前版本（grep `ceiling` 0 命中）。「上级策略 denied 被包内声明放宽」无实现/回归 |
| A3 网络边界绑定 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`（e2）；`approval::classify_scope`/validate 网络 profile digest 校验 | M1 profile 默认 `lease_begin_supported=false` 已在 docs/19 §3.4 如实声明；非缺口 |
| A4 grant TTL 强制上限 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`、`grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2）；`approval.rs:183` `validate_policy`、`execution.rs:6535` `grant_ttl_exceeds_bound` | 无 |
| A5 有界 JSON 解析 | 已实现/已测 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`（e2）；`parse_strict_value`/`parse_bounded_policy`（`approval.rs:243-418`，1 MiB/深度 32/节点 50000，拒重复键/未知字段） | 无 |
| B1 grant 签发子集 | 已实现/已测 | `grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2）；`validate_grant_scope`（`approval.rs:536`）、`execution.rs:6550-6575` | 无 |
| B2 commit 兑换原子性 | 已实现/已测 | `grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2）；`approval::redeem_grant`（`approval.rs:1414`）、`check_grant_redemption` | 无 |
| B3 过期/撤销兑换 | 已实现/已测 | `controller::unit::grant_redemption_priority_transitions_expired_and_rejects_conflicts`；`grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`（e2） | 无 |
| B4 凭据绑定 | 已实现/已测 | `grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`、`policy_tighten_...`（e2）；`old_epoch_fence_chain_rejects_writes_and_guards_unfreeze`（e2） | 无 |
| B5 幂等域 | 已实现/已测 | `controller::unit::idempotency_domain_scopes_fingerprint_retention_and_no_overwrite`；`grant_business_rejections_replay_original_status_code_body_across_restart`、`approval_create_rejection_replays_original_error_across_restart`、`approval_answer_rejection_replays_original_error_across_restart`、`lease_begin_and_settle_rejections_replay_original_errors_across_restart`（e2） | 清理只在 abort 路径调用（`execution.rs:3466`）；终态后 30 天保留的定时清理未接线（保留策略本身有单测） |
| C1 范围内自动通过 | Controller 已实现/已测；端到端未闭合 | `runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`（e2）；`controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement` | **Runner toolhost 未接线**：`crates/evoremote-runner/src/toolhost.rs:764-807` 仍为本地 `AutoApprove`，未调用 Controller 审批/租约路由（docs/19 §3.4 已声明） |
| C2 provider-kind 精确集与歧义 | 已实现/已测 | `controller::unit::option_selection_requires_exactly_one_known_allow_once_and_unique_ids`；`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`（e2） | 无（Controller 侧）；Runner 本地 AutoApprove 仍存在（见 C1） |
| C3 执行租约 begin/撤销顺序与 settle 例外 | 已实现/已测 | `controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement`、`concurrent_begin_revoke_expire_settle_invariants_16_threads_1200_rounds`；`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`（e2） | 无（Controller 侧） |
| C4 fail-closed profile 准入 | 已实现/已测 | `profile_fail_closed_pending_queue_restart_and_approval_expiry`（e2）；默认 profile `lease_begin_supported=false` | 无 |
| D1 范围外排队 | 部分实现 | `profile_fail_closed_pending_queue_restart_and_approval_expiry`（e2，pending 跨 Controller 重启保留）；`Runner RuntimeState::WaitingApproval` 转换表（`crates/evoremote-runner/src/runtime.rs`） | **缺同 attempt 串行/活跃上限**：`create_approval`（`execution.rs:4031-4607`）对同一 attempt 可无限创建 pending 记录；`issue_lease` 只拒绝 `Active` 租约（`approval.rs:1452-1462`、`active_lease_for_attempt` `approval.rs:1059-1071`），不拒绝 `Issued` 并存；与 docs/17 §6「同一 attempt 仅允许一个活跃 ApprovalRecord/执行租约」「一次只有一个活跃 WaitingApproval 决策」不符 |
| D2 离线/过期 | 已实现/已测 | `profile_fail_closed_pending_queue_restart_and_approval_expiry`（e2：answer 过期、sweep 关单、事件/审计/不自动批准） | 过期待决仅在 answer/sweep 触发关闭，**Controller 重启不做过期/失配对账**（见下） |
| E1 迟到作答 | 基本实现 | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`、`approvals_reject_stale_expired_and_unknown_answers_and_are_audited`（e2） | 仅 legacy 无 policy 路径（`execution.rs:4706-4752`）缺 revoked/fingerprint_changed/当前 grant_version；M1 包强制含 approval_policy，故非 M1 路径主缺口，但需如实记录 |
| E2 多选项保真 | 已实现/已测 | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`（e2）；`options` 原样保存 `execution.rs:4155-4170, 4236-4255` | 无 |
| E3 策略收紧运行期裁决 | 已实现/已测 | `policy_tighten_widening_version_ordering_revocation_and_ready_abort`（e2）；`approval::revoke_grants_for_migration`（`approval.rs:2042`） | 无（Controller 侧） |
| E4 显式策略拒绝结构化区分 | 已实现/已测 | `explicit_policy_denial_structured_disabled_distinguished_from_generic_task_disabled`（e2） | 无 |
| F1 秘密与边界 | 已实现/已测 | `package_upload_and_validate_pipeline_categories_and_registry`（e2，`mutation=true` 422 `host_invoke_gated`）；审批 DTO 无秘密字段 | 无 |
| F2 C 条件纪律 | 文档与证据边界已声明 | docs/19 §5.1 明确 E5 UI 未对 M1 Controller 新鲜实跑、docs/14 §0 C 条件不得以排队充当通过 | **端到端真实任务留证未取得**（E5 UI 边界 + Runner toolhost 未接线） |
| G1 并发排序与变异 | 已实现/已测 | `controller::unit::concurrent_begin_revoke_expire_settle_invariants_16_threads_1200_rounds`（16×1200）；docs/19 §3.3 m1–m6 变异已归档 | 无 |
| G2 fence 单调与 settle 例外 | 已实现/已测 | `controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement`、并发单测；m1 变异已归档 | 无 |
| G3 active outstanding 屏障 | 部分实现 | `controller::unit::timeout_escalation_creates_unknown_effect_review_and_settled_is_never_escalated`；`runtime_auto_...`（e2） | 屏障持久化字段存在（`approval.rs:764`，状态序列化随 Authority 落盘），但**重启后恢复屏障并继续等待/超时的直接回归**未见（docs/17 §4.6「崩溃重启后从持久记录恢复屏障并继续等待/超时升级」）；仅随状态文件整体载入 |
| G4 TTL 与过期竞态 | 已实现/已测 | `controller::unit::lease_begin_revoke_settle_exception_and_expiry_enforcement`、`timeout_escalation_...`；`runtime_auto_...`（e2） | 无 |
| G5 Runner 崩溃/重启与结算幂等 | Controller 侧已实现/已测；Runner 侧未接线 | `controller::unit::timeout_escalation_creates_unknown_effect_review_and_settled_is_never_escalated`、并发单测；`lease_begin_and_settle_rejections_replay_original_errors_across_restart`（e2） | Runner 重启后不基于本地内存重建审批/租约、未 settle 到期转未知效果复核、审批路由接线未实现（toolhost 未接线；`runner/tests/m1_restart_probe.rs` 覆盖迁移 epoch/fence，不覆盖 lease 审批结算） |
| G6 人工作答/租约绑定 | 已实现/已测 | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`（e2）；`answer_approval_with_key`（`execution.rs:4621-5100`） | 无（Controller 侧；Runner apply 前 begin 同 C1 未接线） |

### 1.1 审批队列持久化与次日批量作答（docs/14 §4 M2 第 1 项）专项差距

| 项 | 现状 | 缺口（文件:行） |
|---|---|---|
| pending 持久化 | 是：`AuthorityState.approvals` 随状态文件原子落盘（`execution.rs:511`，persist-first `commit_state` `execution.rs:668-690`）；`profile_fail_closed_pending_queue_restart_and_approval_expiry` 验证跨重启保留 | 无 |
| 同 attempt 活跃上限/串行排队 | 否：`create_approval` 未检查已有 pending；同一 attempt 可并存多条 pending/多条 issued 租约 | **真实缺口**：`execution.rs:4031-4110, 4377, 4488, 4559`；`approval.rs:1452-1462` |
| 跨重启对账（过期/终止/旧 epoch fencing 关闭，不复活） | 否：`open_with_clock`（`execution.rs:586-643`）仅轮换 incarnation/吊销旧 Runner 凭据后直接 `commit_state`，不扫描 `approvals` | **真实缺口**：`execution.rs:586-643`；过期仅在 `sweep_lease_timeouts`（`execution.rs:7674-7723`）与 answer 触发 |
| 次日批量作答 | 单条作答路由 `POST /v1/tasks/{id}/approvals/{approval}/answer`（`daemon.rs:47, 953-968`），幂等/迟到拒绝已有测试 | **无队列查询/批量路由**：`EXTERNAL_ROUTES`（`daemon.rs:32-56`）无 pending 队列列表或批量作答接口；逐条调用可行，但「按 task/attempt 列出 pending 队列」「多作答逐条独立验证原子提交」的批量语义未实现、无回归 |
| 已终止/新 epoch fencing 不复活 | 作答时检查 `migration.phase == Aborted`/stale_epoch/stale_attempt（`execution.rs:4809-4838`），拒绝并落审计 | 未作答的 pending 记录在重启/终止后仍保持 `state=pending`（无对账关闭与审计），直到 sweep/answer |

### 1.2 Runner 崩溃自恢复（attempt 语义）

- 已实现/已测：严格运行期状态转换表（`crates/evoremote-runner/src/runtime.rs`；`runtime_and_lock.rs::runtime_transition_table_is_exhaustive_and_strict`、`transitions_are_persisted_audited_and_illegal_transitions_leave_state_unchanged`）；持久化失败锁存 blocked 且内存/磁盘不变（`runtime_and_lock.rs::persist_failure_latches_store_blocked_and_leaves_memory_and_disk_unchanged`）；attempt 完成重放不产生新副作用（`lifecycle.rs::completed_attempt_replays_already_completed_without_new_effects_or_events`）；Controller 失联冻结/reconcile 权威 epoch（`freeze_reconcile.rs` 2 个测试、`e2` `acceptance_4_controller_failure_freezes_runner_and_verifies_cancel_and_recovery`）；重启未知效果不重放（`unknown_effect.rs` 3 个测试）；杀进程/重启三形态（`m1_restart_probe.rs` 5 个测试，docs/19 §4）。
- 真实缺口：Runner 重启后审批/租约恢复与 `lease.settle` 路径未接线到 toolhost（与 §1 C1/G5 同一缺口，G5）；无「Runner 进程重启后 active 审批租约补 settle/未知效果升级」的 Runner 端回归。不把 Controller 侧租约测试等同于 Runner 端到端恢复。

### 1.3 夜间失败安全（docs/01 §10.3）

- 已实现/已测：Controller 所有变更走候选状态克隆 + `commit_state`（`execution.rs:668-690`），持久化失败回滚内存、锁存 `blocked`、返回 `service_blocked`/`persistence_failed` 不假装成功；测试 `failure_semantic_persistence_failure_rolls_back_and_blocks_explicitly`（e2）。Runner 持久化失败锁存、状态大小上限先拒绝再落盘（`runtime_and_lock.rs::persist_failure_...`、`security_and_bounds.rs::state_total_size_limit_rejects_growth_before_disk_or_memory_mutation`）。断网/控制面失联 10 秒冻结与拒绝记录（`acceptance_4_...`，e2）。
- 真实缺口/未验证：
  1. **审批创建/租约路径的持久化失败直接回归缺失**：虽然共用 `commit_state`，但没有针对「approval create 落盘失败 → 不产生 ApprovalRecord、不进入 WaitingApproval、返回错误并锁存」的命名回归；本轮补（§3 B-3）。
  2. **磁盘满（ENOSPC）未真实仿真**：现有持久化失败注入非 ENOSPC 文件系统满盘；无服务端剩余空间预检/配额门（docs/14 R7 缓解「预检配额 + 显式阻塞 + 次日可见告警队列」未实现，告警队列不存在）。
  3. **审计不丢的边界**：审计与权威状态同文件同事务落盘；落盘失败时该次拒绝/失败审计只存在于被丢弃的候选，**不落盘**（`commit_state` 失败路径不保留审计），只有内存 `blocked` 状态与后续 `service_blocked` 响应；无独立 out-of-band 失败日志/告警。docs/01 §10.3「无法可靠记录时对外暴露服务故障」由 `service_blocked` 满足，但「不丢审计」在磁盘满时并不成立，如实记录为未闭合项。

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
  - **B-1 审批队列串行化**：同一 attempt 存在未过期 pending 审批记录时，新 `create_approval` fail-closed 拒绝（409 `approval_in_flight`）并落拒绝审计/幂等拒绝记录，不新增第二条活跃 pending；过期 pending 不阻塞新请求（由 answer/sweep 关闭）。
  - **B-2 Controller 启动对账**：`Authority::open_with_clock` 载入权威状态后、提交前，对 pending 审批逐条对账：所属迁移 abort → 关闭 `revoked`；所属迁移非当前 owner attempt/epoch 或阶段已非 Committed/Resumed → 关闭 `invalid`（被新 epoch fencing 不复活）；已过期 → 关闭 `expired`；逐条落审计并原子持久化；不自动批准、不执行工具。
  - **B-3 夜间失败安全回归**：补审批创建路径持久化失败（记录不落盘、不产生 pending 状态、返回错误并锁存 blocked）的回归测试。
- 每项配回归测试；变异 ≥3 红（在 `/tmp` 副本或直接注入后还原，记录证据）。
- 实施结果与变异证据见 §3（完成后回填）。

## 3. 实施记录

### 3.1 B-1 审批队列上限 fail-closed（commit `efc0f52`）

- 实现：`MAX_ACTIVE_PENDING_APPROVALS_PER_ATTEMPT = 16`（`execution.rs` 顶部常量）；`create_approval` 在创建新记录的同一 gate 中统计同 tenant/task/attempt 下 `state == "pending" && now <= expires_at_unix_ms` 的活跃记录数，达到 16 时拒绝 `409 approval_in_flight → approval_queue_full`（details 含 `active_pending/max_active_pending/reason`），落 `create_approval` 拒绝审计并按既有幂等域持久化拒绝结果（同 key 同 body 重放原 409 且不重复审计/不再评估队列）。不新增记录、不自动批准；已过期 pending 不占额度（由 answer/sweep/重启对账关闭）。
- 说明：docs/17 §6 同时要求「一次只有一个活跃 WaitingApproval 决策」与「队列 FIFO 记录多个请求」；既有回归（`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`、`human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`）明确依赖同 attempt 多条排队请求与后续作答，因此本轮采用「有界 FIFO 队列 + 超限 fail-closed 拒绝并审计」闭合无界增长缺口，未改变既有排队/作答语义。
- 回归：`e2_controller.rs::approval_queue_cap_fails_closed_and_rejection_replays_idempotently`（16 条排队成功、第 17 条 409 + 审计 + 无记录、同 key 重放原 409、过期后额度释放）。

### 3.2 B-2 Controller 启动对账（commit `efc0f52`）

- 实现：`Authority::open_with_clock` 在载入权威状态、轮换 incarnation 后、提交前调用 `reconcile_pending_approvals_on_open(&mut state, startup_now)`（`execution.rs`）。逐条处理 pending（含 legacy `state=None && answered_option=None`）审批：
  1. 所属任务无迁移或迁移已非 `Committed/Resumed` → 关闭 `invalid`（`task_migration_missing` / `migration_not_executing`）；
  2. 所属迁移 `Aborted` → 关闭 `revoked`（`migration_aborted`）；
  3. 归属 attempt/epoch 非当前迁移 owner（新 epoch fencing / 旧 attempt）→ 关闭 `invalid`（`stale_attempt_or_epoch`，优先于过期）；
  4. `now > expires_at_unix_ms` → 关闭 `expired`（`expired`）；
  5. 仍有效 → 保持 `pending` 不变（不丢失队列）。
  每次关闭写 `decision_kind`（`expired` 或 `rejected`）、落 `approval_reconcile` applied 审计（detail 含 approval_id/关闭状态/原因）并在有迁移时落 `approval_reconciled` 事件；全部变更随 `commit_state` 原子落盘（失败则 open 失败，不假装成功）；不自动批准、不签发租约、不执行工具。
- 回归：`e2_controller.rs::controller_restart_reconciles_pending_approvals_expired_and_fenced`（过期 pending 重启后 `expired` + 审计/事件 + 迟到作答 `expired`；reverse commit 新 epoch 3 后旧 pending 重启关闭 `invalid` + 审计 `stale_attempt_or_epoch` + 旧 epoch 作答 `stale_epoch`；状态保持 `invalid` 不复活）。

### 3.3 B-3 夜间持久化失败回归（commit `efc0f52`）

- 实现：复用既有 persist-first `commit_state`（`execution.rs:668-690`），无需改代码路径；补齐审批创建路径的命名回归。
- 回归：`e2_controller.rs::approval_create_persistence_failure_does_not_queue_or_fake_success`（状态文件替换为目录注入持久化失败：返回 `503 persistence_failed` + `authoritative_state_required=true` + `details.blocked=true`；重试 `503 service_blocked`；恢复持久化文件并重启后无 `pf-approval` 记录、无 `approval_requested` 事件、无对应 create_approval 审计，未进入 WaitingApproval/未假装成功）。

### 3.4 变异验证（≥3 红，源文件已还原并校验 SHA-256）

临时副本目录 `/tmp/evoremote-m2-mutation/`；`execution.rs` 原/还原 SHA-256 均为 `ed33012a0aeae1bc3c782bbb66879722b5e6243676b005d7d0d268a14d7c4346`。

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| m1 | 队列上限判断加 `false &&`（禁用上限） | `approval_queue_cap_fails_closed_and_rejection_replays_idempotently` | FAILED（第 17 条未被拒，断言失败） |
| m2 | 禁用 `reconcile_pending_approvals_on_open` 调用 | `controller_restart_reconciles_pending_approvals_expired_and_fenced` | FAILED（过期/旧 epoch pending 未关闭） |
| m3 | 过期分类条件加 `false &&`（禁用过期关闭） | 同上 | FAILED（过期 pending 仍为 pending） |

### 3.5 全量测试

- 基线：`cargo test --workspace --no-fail-fast` = 164 passed / 0 failed / 1 ignored（本轮开工实测）。
- 本轮后：`cargo test --workspace --no-fail-fast` = **167 passed / 0 failed / 1 ignored**（e2_controller 35 → 38，净增 3；见 §3.6 记录）。
- 边界遵守：未触碰 `handback.rs` / `reverse.rs` / `production.rs` / `handback_coordinator.rs`；未改 `evoremote-protocol` wire schema；未改 E2/E3/E6-min 语义；未改 EvoBuddy 仓。

### 3.6 提交与最终核对

- `61130a2` docs(21): M2 unattended hardening gap audit
- `efc0f52` feat(m2): bound approval queue, reconcile pending approvals on restart, and cover persist failure
- `docs(21): record M2 hardening implementation and mutations`（本记录提交，不 push）
- 最终 `git status` 干净（本地 commit，未 push）。

## 4. 未验证项与遗留

- 上述 M2 前 gate 四项均未闭合（§1.4）。
- 上级策略 ceiling 交集（A2）、pending 队列查询/批量作答路由、Runner toolhost 审批/租约接线、Runner 重启审批恢复、G3 屏障重启恢复直接回归、磁盘 ENOSPC/告警队列、持久化失败独立审计通道，均保留为后续项。
- B-1 仅限制同 attempt 未过期 pending 数量；`issue_lease` 仍只拒绝 `Active` 租约（`Issued` 并存为既有测试语义，未改）；A2 上级策略模型未实现；本任务未修改 Runner。
- 本任务不宣称 Runner 端到端 TOCTOU 闭合或真实夜间实跑 C 条件达成。
