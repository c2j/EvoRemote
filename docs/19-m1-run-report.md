# EvoRemote M1 实跑与审批语义实施记录

- 日期：2026-12-24
- 分支：`c2j/m1-run`（基于 `origin/main` `e8a3d52`，含 PR#20 docs/17 审批语义 + docs/18 出口探针 rev7、PR#15 E2 Controller、PR#17 E3 Runner、PR#19 E6-min 反向交接、EvoBuddy PR#115 E1 交接）
- 范围：`docs/14-production-plan.md` §4 M1 隔离实验（选项 b）——出口白名单实测、审批语义执行、端到端链路、三种重启形态探针与旧 epoch/fence 验证。
- 结论摘要：
  - 出口白名单：隔离容器两阶段实测完成，阶段 1 `overall=pending_evidence`，阶段 2 `overall=pass`（exit 0，28 用例）。**非 Mars 真机实测**。
  - 审批语义：Controller 侧按 docs/17 实现 grant/策略/审批/执行租约/屏障/过期/幂等/审计，新增 24 个通过测试（8 单元 + 11 集成 + 5 重启探针）与 6 项变异验证（含 21-r1 Major-1 业务拒绝持久化/重放形状回归与 m4–m6 变异抽测）；Runner toolhost 尚未接线，见 §4 诚实边界。
  - 端到端链路：容器内带 M1 policy/grant 的 E2 正向替代链路（E2→E3→E6 正向/恢复执行/反向/哈希一致/冲突提示）测试通过；EvoBuddy E5 UI 明确列为边界，客户端与 M1 Controller 的字段差距已显式记录并给出后续项，不宣称新鲜 E5 UI 实跑。
  - 重启探针：守护进程 kill -9、Runner 进程重启、服务器整机重启（容器级等效）三形态全部通过；Mars 未执行已显式 BLOCKED 并给出解锁路径与等价范围表。
  - 全量测试：宿主与容器 `cargo test --workspace` 均 **164 passed / 0 failed / 1 ignored**；本地基线 140 passed / 1 ignored，净增 24 个通过测试。
  - 本分支提交为本地 commit，**未 push**。

---

## 1. 交付文件与职责

| 文件 | 内容 |
|---|---|
| `crates/evoremote-controller/src/approval.rs` | 净新增审批域：policy 有界严格解析/规范摘要/校验/放宽检测、grant 签发/兑换/过期/撤销、方案选择、运行期决策矩阵、执行租约/不可变 fence/settle 例外/撤销屏障/超时升级未知效果复核、需求域幂等（内生 fingerprint + 保留期）、8 个单元测试（含 16 线程 × 1200 轮并发压测）。 |
| `crates/evoremote-controller/src/execution.rs` | `Authority` 集成：包内 `approval_policy` 校验、grant issue/revoke/tighten、approval create/answer、lease begin/settle、barrier、lease-timeout-sweep、运行期自动审批路径、幂等与持久化回滚、审计/事件、profile 注册与默认 fail-closed。 |
| `crates/evoremote-controller/src/daemon.rs` | 新增外部路由 `grant` / `grant/revoke` / `grant/tighten` / `attempts/{attempt}/barrier` / `lease-timeout-sweep`，内部 Runner 路由 `approvals` / `leases/{lease}/begin` / `leases/{lease}/settle`；`DaemonConfig::add_egress_profile`；答案幂等 key 透传。 |
| `crates/evoremote-controller/src/package.rs` | 包校验拒绝 detail 透传与严格 JSON 解析接入。 |
| `crates/evoremote-protocol/src/e2.rs` | M1 线类型：`GrantIssueBody`、`GrantRevokeBody`、`GrantTightenBody`、`LeaseBeginBody`、`LeaseSettleBody`；ReadyCredential/CommitBody 可选 `grant_id`/`grant_version`/`policy_digest`；请求/响应形状与既有错误 envelope 兼容。 |
| `crates/evoremote-controller/tests/e2_controller.rs` | 7 个新审批集成测试（覆盖 docs/17 A1–G6/F1/F2）与既有失败语义/旧 epoch/重启回归。 |
| `crates/evoremote-runner/tests/common/mod.rs`、`e2e.rs`、`epoch_fence.rs` | 测试夹具补齐 `approval_policy`、预执行 grant 签发与 commit 绑定；双向迁移/旧 epoch 回归按 M1 语义更新并加强，未弱化断言。 |
| `crates/evoremote-runner/tests/m1_restart_probe.rs` | 5 个重启探针测试（子进程控制器/Runner、父进程 kill -9 场景、容器 setup/replay 模式）。 |
| `experiments/m1/restart-probe/run_container_restart_probe.sh` | 固定路径/容器名的容器级整机重启探针编排脚本。 |
| `experiments/m1/egress-whitelist/container/` | 容器外强制点（iptables/ip6tables + SNI 代理）与两阶段探针编排脚本。 |
| `experiments/m1/results/**` | 全部原始证据与摘要（§2–§7）。 |
| `docs/02-protocol.md`、`docs/17-m1-approval-semantics.md`、`docs/18-m1-egress-whitelist-probe.md` | 路由表与文档状态同步；设计语义不变，交叉引用本报告与诚实边界。 |

---

## 2. 出口白名单实测（阶段 1 + 阶段 2）

证据目录：`experiments/m1/results/egress/container/`。按 docs/18 两阶段工作流，在隔离任务容器 `evoremote-m1-probe`（hostname）与专用外部强制点容器（iptables/ip6tables + SNI passthrough proxy）内执行；配置为 `whitelist.m1-isolated.json` / profile `opencode-v1-m1-isolated`。证据由容器外主机采集/归档。

| 项目 | 值 |
|---|---|
| 阶段 1 | `probe_phase.json`，`overall=pending_evidence`，exit 0（`phase1.exitcode.txt`=0） |
| 阶段 2 | `probe_report.json`，`overall=pass`，exit 0（`phase2.exitcode.txt`=0）；`summary.errors=[]` |
| 用例数 | 28：4 个 allow/DNS 正向用例（passed）+ 24 个 deny 用例（`probe_rejected=true`，含容器外强制点拒绝证据） |
| 证据 schema | `deny_evidence.json` `schema_version=3`，双哈希 `policy_digest` / `config_sha256`，真实时钟窗口、slack/skew 与 live 环境重观测均通过 |
| 策略/配置摘要 | `policy_digest=sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871`；`config_sha256=453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d` |
| 探针起止窗口 | `1798094140205..1798094189667` |
| 证据窗口 | `1798094140205..1798094190328`（`collector_host=ChendeMacBook-Air.local`，`task_hostname=evoremote-m1-probe`） |
| 拒绝计数增量 | `summary_denied_count_delta=44` |
| 归档哈希 | `probe_phase_sha256=sha256:8876ee203447f7a07a15943acc2e1ec3733b559068999a9ccc4183f0d5c8ef6b`；`deny_raw_sha256=sha256:2658dd036c06cbd71884923ee2f036754afdc2c98fc9881453491a54b1344dda` |
| 探针脚本哈希 | `sha256:65740899503693d5f78d7adba023a97c8b9724822271ebc6473696ef4000aae5`（rev 6，未改） |

说明：正向用例实际完成 TLS（TLSv1.3）并收到 HTTP 响应（provider 401、git 200）；deny 用例同时具有探针侧未连通/拒绝与容器外强制点日志/计数器证据。`summary.json` 记录 `phase1_overall=pending_evidence`、`phase2_overall=pass`、`phase2_exit_code=0`。本结果是隔离容器/隔离 profile 语义，**不宣称 Mars 不受限网络或生产网络强制已验证**。

---

## 3. 审批语义执行（docs/17）

### 3.1 实现范围

- **policy 随包**：`approval_policy` 成为 policy 类目必需字段（缺失 `missing_approval_policy`）；严格 JSON 解析（拒重复键/未知字段，1 MiB / 深度 32 / 节点 50000 上限，`bounds_exceeded`）；规范编码摘要与 `policy.digest` 比对（`digest_mismatch`）；TTL `max_ttl_seconds` 必填整数 `1..28800`（`grant_policy_invalid`）；网络绑定 profiledigest 校验（`network_binding_invalid`）；策略版本只增不放宽（`policy_widening`）。
- **grant**：签发限定 `pre_grantable` 子集（`undeclared`/`disabled`）；TTL 上限 `min(max_ttl_seconds, 28800)`（`grant_ttl_exceeds_bound` 并审计）；commit 前绑定迁移/策略/TTL，commit 时原子兑换绑定目标 attempt/epoch（`issued→redeemed`），失败回滚；过期/撤销/重复兑换按 G1–G7 优先级拒绝并审计；重复 commit 幂等不二次兑换；`migration_aborted`/`policy_superseded` 撤销原因持久化。
- **运行期决策矩阵**：显式策略拒绝返回顶层 `disabled` + details `{policy_denied:true, denial_kind:"policy_denied", matched_rule, policy_version, policy_digest}`；通用任务禁用/未声明分别返回 `policy_denied:false, denial_kind:"disabled"|"undeclared"`；撤销、fingerprint 变化、过期待批、选项歧义（`unknown_permission_kind`/`duplicate_option_id`/`auto_grant_no_allow_once`/`multiple_allow_once`）均不自动批准并落审计；仅精确已知 kind + 唯一 option_id + 恰一个 `allow_once` 才自动批准。
- **执行租约/屏障**：每个 allow 决定签发绑定 option/attempt/epoch/fence/grant/policy 的 ExecutionLease；`begin` 原子校验 issued+owner/attempt/epoch/fence+grant 有效期+profile 支持（默认未注册 profile fail-closed `lease_begin_unsupported`）；撤销/收紧/过期推进 `current_fence`、issued 租约转 revoked/expired、active 租约进入 draining 屏障；`settle` 仅接受 active 且不可变 `lease.fence_token`（撤销后仍成功排空），重复 settle 幂等、不同 settlement 冲突 `settlement_conflict`；active 超时升级未知效果复核 `unknown_effect_review_id` + barrier `unknown_effect_escalated`；`lease-timeout-sweep` 同时过期待决审批（`approval_expired`）且不自动批准。
- **人工作答矩阵**：优先级 404 跨租户/不存在 → already_answered → revoked → expired → stale_epoch → stale_attempt → fingerprint_changed → stale_grant_version → unknown_option → accept；allow 类型作答签发 issued lease（必须先 begin 才能 settle）；reject 选项记录 `state=approved / decision_kind=human_answered / lease=null` 并审计不签发租约、无副作用。
- **幂等/审计/持久化**：需求域 `(tenant, principal, operation, resource_scope, idempotency_key)`，内生 fingerprint，查重先于 gate，跨重启持久，冲突 `idempotency_conflict`，拒绝与成功同等审计；幂等记录原子持久化 `{status, code, body}`，业务拒绝也落记录且重放按原 HTTP 状态/错误形状返回（含 grant issue/revoke/tighten、approval create/answer、lease begin/settle 的拒绝重放与跨重启回归）；所有变更 persist-first，失败回滚并锁存 blocked。

### 3.2 回归测试与验收映射

完整映射与测试清单见 `experiments/m1/results/approval/summary.json`。关键测试：

| docs/17 验收 | 主要回归测试 |
|---|---|
| A1/A2/A3/A4/A5 | `approval_policy_validation_digest_ttl_bounds_and_network_binding`、`policy_tighten_widening_version_ordering_revocation_and_ready_abort` |
| B1/B2/B3/B4/B5 | `grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`、`approval::tests::grant_redemption_priority_transitions_expired_and_rejects_conflicts`、`approval::tests::idempotency_domain_scopes_fingerprint_retention_and_no_overwrite`、`grant_business_rejections_replay_original_status_code_body_across_restart`、`approval_create_rejection_replays_original_error_across_restart`、`approval_answer_rejection_replays_original_error_across_restart`、`lease_begin_and_settle_rejections_replay_original_errors_across_restart` |
| C1/C2/C3/C4 | `runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`、`profile_fail_closed_pending_queue_restart_and_approval_expiry`、`approval::tests::option_selection_requires_exactly_one_known_allow_once_and_unique_ids`、`approval::tests::lease_begin_revoke_settle_exception_and_expiry_enforcement` |
| D1/D2 | `profile_fail_closed_pending_queue_restart_and_approval_expiry` |
| E1/E2/E3/E4 | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`、`policy_tighten_widening_version_ordering_revocation_and_ready_abort`、`explicit_policy_denial_structured_disabled_distinguished_from_generic_task_disabled`、`approvals_reject_stale_expired_and_unknown_answers_and_are_audited` |
| F1/F2 | `explicit_policy_denial_structured_disabled_distinguished_from_generic_task_disabled`、`package_upload_and_validate_pipeline_categories_and_registry`、`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout` |
| G1–G6 | `approval::tests::concurrent_begin_revoke_expire_settle_invariants_16_threads_1200_rounds`（16 线程 × 1200 轮）、`approval::tests::lease_begin_revoke_settle_exception_and_expiry_enforcement`、`approval::tests::timeout_escalation_creates_unknown_effect_review_and_settled_is_never_escalated`、`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout`、`human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`、`lease_begin_and_settle_rejections_replay_original_errors_across_restart`、变异 m1–m6 |

测试包含：grant/lease/审批跨 Controller 重启队列持久化、跨租户 404 无 oracle、旧 epoch/attempt/grant_version 拒绝、策略收紧撤销旧 grant、人工 reject 无租约、barrier draining→drained/unknown_effect_escalated、lease timeout 不标记未执行、幂等冲突审计、sweep 不自动批准，以及 grant/approval/lease 业务拒绝的原状态码/错误形状重放与跨重启回归等。

### 3.3 变异验证（≥3）

证据：`experiments/m1/results/mutations/summary.json` 与各 patch/失败日志；源文件已还原并校验哈希（`approval.rs` `d8dae243...`，`execution.rs` `45aaf476...`）。

| 变异 | 注入缺陷 | 目标测试 | 结果 |
|---|---|---|---|
| m1 | settle 强制要求 `current_fence`（去掉不可变 lease.fence_token 例外） | `lease_begin_revoke_settle_exception_and_expiry_enforcement`、`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout` | FAILED（unit `fence_mismatch` 错误；integration 409 vs 200）；已捕获 |
| m2 | 运行期决策禁用 revoked 优先级 | `runtime_decision_matrix_distinguishes_disabled_undeclared_denied_revoked_fingerprint_pending`、`runtime_auto_approval_option_ambiguity_lease_lifecycle_revoke_and_timeout` | FAILED（invalid/fingerprint_changed vs revoked；integration 200 pending vs 409）；已捕获 |
| m3 | 人工作答禁用 `stale_grant_version` 检查 | `human_answer_matrix_cross_tenant_reject_option_and_human_lease_binding`、`approvals_reject_stale_expired_and_unknown_answers_and_are_audited` | FAILED（200 接受旧 grant_answered vs 409）；已捕获 |
| m4 | 业务拒绝幂等持久化禁用（`approval_remember_rejection` 对 status≥400 直接返回） | 四条业务拒绝重放与跨重启回归（grant、approval create/answer、lease begin/settle） | FAILED（缺失 grant_issue/lease_settle/approval_create/approval_answer 幂等记录）；已捕获 |
| m5 | 拒绝重放忽略持久化的错误码/状态直接 `Ok(body)` | 四条业务拒绝重放与跨重启回归 | FAILED（原 409 重放变成 200）；已捕获 |
| m6 | 拒绝幂等查重被跳过（重放重新执行 gate） | 四条业务拒绝重放与跨重启回归 | FAILED（重放增加审计/事件、重复 create 返回 approval_exists 而非原 disabled、状态相关拒绝重跑）；已捕获 |

### 3.4 诚实边界（必须与实现一致）

- **Runner toolhost 尚未接线**：`crates/evoremote-runner/src/toolhost.rs` 运行期仍为本地 AutoApprove 模式，未调用 Controller 的审批/租约路由；本报告只证明 Controller 侧语义、路由与回归，不声称 Runner 端到端强制 TOCTOU 已闭合，也不把 Controller 测试通过写成与 EvoBuddy #111 进程内闸门等价。
- **profile fail-closed**：未显式注册 egress profile 时默认 M1 profile 的 `lease_begin_supported=false`，自动/人工 allow 的 `lease.begin` 均被 `lease_begin_unsupported` 拒绝并审计；只有部署配置显式 `DaemonConfig::add_egress_profile(..., lease_begin_supported=true)`（测试用 `TestEnv::start_lease`）才启用租约路径。
- **人工作答 reject 语义**：reject 选项返回 `state=approved/decision_kind=human_answered/lease=null`，记录审计但不签发租约、不产生副作用。
- **错误/路由形状**：新路由与请求/响应形状已同步 `docs/02-protocol.md`；实现路由表以 `daemon.rs` 的 `EXTERNAL_ROUTES` / `INTERNAL_RUNNER_ROUTES` 与 `/v1/capabilities` 为准。
- **eb-kernel 对照义务**：本 M1 改动未修改、也未逐行对照 EvoBuddy `crates/eb-kernel/src/kernel.rs` 的 create_run/create_task/dispatch/legacy-grant 路径（不在 M1 范围）；EvoBuddy #110/#111/#112 回归证据见 §6.2（可写文件容器 163 passed/0 failed，`crates/eb-kernel` 相对 `9d13262..925d85a` 零 diff）。不宣称完成了未做的 kernel 逐行对照。

---

## 4. 三种重启形态探针（E7-min/M1 持久 fence）

测试：`crates/evoremote-runner/tests/m1_restart_probe.rs`（5 个测试）+ 容器编排 `experiments/m1/restart-probe/run_container_restart_probe.sh`；证据 `experiments/m1/results/restart/container/`。

| 形态 | 实现/测试 | 结果 |
|---|---|---|
| ① 守护进程 kill -9 重启 | `m1_restart_probe_controller_kill9_and_runner_process_restart`（父测试启动 Controller 子进程、完成回迁 commit 后 SIGKILL、重启并重放） | 通过 |
| ② Runner 进程重启 | 同上父测试及子 Runner 进程（持久化 RunnerStore 重载） | 通过 |
| ③ 服务器重启 | 容器级整机重启：`docker kill -s KILL` 杀掉服务器节点容器（exit 137），同一持久化卷启动 replay 容器（`m1_restart_probe_container_setup` → `container_replay`） | 通过 |

容器证据关键事实（`replay-result.json`、`runner-result-container.json`、`ready.json`、`authority-after-reverse.json`）：

- 被 kill 容器 `killed-inspect.json`：`exit_code=137`；replay 容器 `replay-inspect.json`：`exit_code=0`；`container-replay.exitcode=0`，日志 `M1_CONTAINER_REPLAY_OK`，1 passed / 0 failed。
- 重启后旧 Runner token：`old_token_dispatch` / `old_token_freeze_report` 均 **401 `runner_credential_rejected`**；同 Runner 重注册得到新 token（`new_token_changed=true`）。
- 旧 epoch 写请求（claim/ack/dispatch/event/cancel_status/reconcile）全部 **409 `epoch_fenced`**；旧事件未进入任务事件流（`old_epoch_event_absent=true`）。
- 已消费 forward/reverse Ready 凭据重放均 **409 `credential_replayed`**。
- 持久 fence：`active_fenced_epochs=[1,2]`，`task_execution_epoch=3`；从权威状态文件恢复的 `authority_sha256=sha256:35a28d7e...` 与重启前一致；重启前审计（seq 46，commit `execution right committed: epoch 2 -> 3`）跨重启保留（`pre_restart_audit_persisted=true`）。
- Runner 子进程重放旧 epoch：`rejected_code=epoch_fenced`，本地 `frozen=true`、`freeze_reason=controller_epoch_fenced`、attempt `Stopped`、effects=2、audits=13（未创建新 effect/attempt）。
- 同 `replay-result.json` 也记录 `runner_process_restart_replay`（Runner 进程重启模式）：旧 token 401、旧 epoch 409、消费凭据 409、fence/epoch 持久，`new_token_changed=false`（未重启 Controller 时 token 不变）。

### 4.1 部署清单：重启编排方式（写死）

M1 服务器重启形态采用**容器级整机重启等效**（docs/14 缺口 6 允许“可编排的容器级整机重启或 VM 快照恢复实现等效控制面/Runner 全内存态丢失”），编排方式固定如下，不得静默改为两形态：

1. 固定镜像 `evoremote-rust:bookworm`、固定容器名 `evoremote-m1-server-node`、固定持久化卷宿主路径 `/tmp/evoremote-m1-probe-data` 与目标缓存 `/tmp/evoremote-m1-probe-target`（脚本 `experiments/m1/restart-probe/run_container_restart_probe.sh`，清理只用显式固定路径，不使用动态 `rm -rf`）。
2. setup 容器在持久卷 `/probe` 上完成 Controller 反向 commit 并写入 ready 标记；宿主采集 `ready.json`/`authority-after-reverse.json` 与哈希。
3. 使用 `docker kill -s KILL evoremote-m1-server-node` 终止整个服务器节点容器（不先优雅关闭；容器内 Controller/Runner 内存全丢失），`docker inspect` 记录 exit 137。
4. 以新容器（同持久卷、新 hostname `evoremote-m1-restart-node-recovered`）运行 replay 模式，重放旧凭据/旧 epoch 写/旧启动消息并断言全部拒绝且 fence 持久。
5. 采集 `replay-result.json`、`runner-result-container.json`、`container-replay.log`/exitcode 与 inspect 文件；最后按固定容器名/固定路径清理。
6. 生产/Mars 实机部署时须按同一判定：整机重启/VM 快照恢复后执行相同重放；若目标环境无法编排等效重启，按 docs/14 显式标记 E7-min/M1 BLOCKED 并写明解锁路径，不得只跑两形态或跳过。

### 4.2 Mars 阻塞标注

**Mars 未执行（BLOCKED）**：本环境无法访问 Mars 主机（非交互 `ssh c2j@Mars` 超时/退出 255），未做 Mars 真机或 VM/宿主机编排验证，不声称 Mars 通过。按 Owner 授权使用本地 Docker 容器（Linux bookworm 用户态）做 Controller+Runner+容器级整机重启替代验证；Mars 侧验证保留为显式待办。

**解锁路径**：恢复 Mars 可达的 SSH/账号或由 Owner 在 Mars 执行；在 Mars 上运行 docs/13 环境探针 + 本分支 `cargo test --locked --workspace`，并按 §4.1 等价方式执行真实服务器/VM 级重启探针（记录启动编排命令与 inspect/日志）；交付前重跑全量测试与重启三形态，再更新本节状态。

### 4.3 等价范围表

| 验证维度 | 本机 / Docker 容器覆盖 | 与 Mars 的等价范围 | 边界/不等价项 |
|---|---|---|---|
| 守护进程 kill -9 重启后旧凭据/旧 epoch 重放 | `m1_restart_probe_controller_kill9_and_runner_process_restart` 通过；退出状态/审计持久/旧 writer 未复活 | 同一 Rust 源码 + Linux 进程/flock/文件语义；SIGKILL 丢内存态 | Mars 真机守护进程托管/重启策略未验证 |
| Runner 进程重启后重放 | 同测试 + 容器 replay 模式通过；持久化 Store 重载、冻结锁存 | 同源码 + Linux 文件/进程语义 | Mars 宿主文件系统差异未验证 |
| 服务器整机重启（持久 fence） | 容器级 `docker kill -s KILL` 整容器 SIGKILL + 同持久卷新容器 replay 通过；exit 137；authority sha 不变 | 等效“控制面/Runner 全内存态丢失 + 权威存储持久保留”；共享宿主 Linux 内核 | 非真正 Mars VM/物理重启；未验证宿主内核崩溃/断电/磁盘掉电语义、跨机存储 |
| 旧 epoch 凭据/写请求拒绝与审计 | 401 `runner_credential_rejected`、409 `epoch_fenced`、409 `credential_replayed`、旧事件不进入流、审计持久 | 测试语义等价；fence 来自权威存储持久状态 | Mars 发行版/内核/文件系统（NFS/overlay 等）差异未验证 |
| 审批/租约/屏障持久化与重启 | Controller 测试跨重启保留 pending 审批、grant、lease/barrier、幂等域；`m1_restart_probe` 跨重启审计持久 | 同源码 + Linux 文件/flock/进程语义 | Mars 宿主级重启/多机尚未验证 |
| 出口白名单 | 隔离容器/外部强制点通过（§2） | 隔离 profile 网络命名空间与真实 iptables/SNI 语义 | 非 Mars 不受限网络/真实生产出口；威胁模型未覆盖项见 docs/18 §2.3 |
| 真实 ACP/OpenCode 与 E5 UI | 未验证（fake ACP；E5 UI 明确列为边界，客户端字段不兼容） | — | Mars/真实 agent/E5 UI 客户端更新后需补跑 |

---

## 5. 端到端链路（E2 Controller → E3 Runner → E6-min 反向）

测试：`crates/evoremote-runner/tests/e2e.rs::container_e2e_controller_handoff_runner_resume_execute_reverse_bundle`。
容器证据：`experiments/m1/results/e2e/container/e2e-test.log`、`.exitcode`（exit 0；`1 passed; 0 failed; 0 ignored; 0.56s`）。

覆盖链路：

1. 正向：生成带 `approval_policy` + policy digest 的交接包，Controller `validate`/`source-release`/`commit` 并签发/兑换预执行 grant（ReadyCredential/Commit 绑定 `grant_id`/`grant_version`/`policy_digest`）。
2. E3 Runner 恢复/领取启动意图/派发/恢复执行（fake ACP agent 工具调用），事件/审计/结果产物落地。
3. 反向：打包反向交接、签发反向 grant、Controller 反向 commit 创建新 epoch（1→2→3），旧 epoch/fence 拒绝旧写入，产物/文件哈希验证一致。
4. 冲突提示：本地存在未提交改动/冲突时不覆盖，返回冲突提示。
5. Controller 重启后旧凭据/旧 epoch 被拒（e2e 内重启验证）。

### 5.1 带 M1 policy/grant 的 E2 正向替代链路与 E5 UI 边界

本节证据是带 M1 policy/grant 的 E2 正向替代链路（即上文容器 e2e 测试：E2 Controller 签发/兑换 grant → E3 Runner → E6-min 反向），**E5 UI 明确列为边界**，不作为已实跑项。实际核查 EvoBuddy worktree `/Users/c2j/orca/workspaces/EvoBuddy/e5-transfer` HEAD `6393d14143452d2f301a55edc1c10d77bf0406e5`（2026-12-22）发现：

- E5 现有结果（2026-12-22）针对旧 pre-M1 controller 镜像 `evobuddy-e5-controller:local`，其 E2 package policy 仅含 `authority`/`digest`/`policy_version`/`requested_host_invoke`，**无 `approval_policy`**；E5 客户端代码中 `approval_policy`/`grant_id`/`grant_version` 检索均为 0 命中。
- M1 Controller 要求 package policy 含 `approval_policy` 规范摘要，且 commit 绑定预执行 grant；因此该 HEAD 的 E5 客户端无法直接对 M1 Controller 完成新鲜一键正向提交。
- 按任务边界未修改 EvoBuddy；在 `experiments/m1/results/e2e/container/e5-boundary.json` 显式记录边界 `E5_UI_forward_not_rerun_against_M1_controller`、E5 结果/包哈希（package `edbd962e...`、handoff archive `9b1128e7...`）、无字段证据、M1 要求、替代证据（即上文容器 e2e 测试与日志）与后续项：需更新 EvoBuddy E5 `eb-transfer`/UI harness 输出 `approval_policy` 并在 commit 前签发/兑换 grant，再重跑对 M1 Controller 的一键 UI 正向流（属 EvoBuddy 侧后续工作）。**不宣称 E5 UI 对 M1 Controller 新鲜实跑通过。**

---

## 6. 测试、EvoBuddy 回归与变异汇总

### 6.1 全量测试事实

| 环境 | 命令/日志 | 结果 |
|---|---|---|
| 本地宿主（macOS） | `cargo test --workspace`；`experiments/m1/results/approval/host/workspace-test.log`，exitcode 0 | **164 passed / 0 failed / 1 ignored** |
| 容器 Linux（`evoremote-rust:bookworm`，只读挂载源码 + 固定 target） | `cargo test --locked --workspace`；`experiments/m1/results/approval/container/workspace-test.log`，exitcode 0 | **164 passed / 0 failed / 1 ignored** |

分组（本地/容器一致）：controller lib 74 passed + 1 ignored、e2_controller 35、evoremote-protocol lib 10、runner 集成：e2e 1、epoch_fence 1、freeze_reconcile 2、lifecycle 6、m1_restart_probe 5、runtime_and_lock 6、runtime_faults 5、security_and_bounds 7、stop_boundary 4、terminal_tree 3、unknown_effect 3、doc-tests 2。基线 140 passed / 1 ignored，净增 24 个通过测试（approval unit 8 + e2_controller 新集成 11 + restart probe 5）。

### 6.2 EvoBuddy #110/#111/#112 回归与 eb-kernel 零改动

证据：`experiments/m1/results/evobuddy/summary.json`、`experiments/m1/results/evobuddy/container/plugin-ext-loader-lib-writable.log`（exit 0）。

- HEAD `6393d14` 包含 PR#110 `d19e4b9`、PR#111 `82c35e6`、PR#112 `925d85a` 祖先（`git merge-base --is-ancestor` 均为 true）。
- 可写容器工作目录重跑 `eb-plugin-ext-loader --lib`：**163 passed / 0 failed / exit 0**（含 `protocol_gate_rechecks_content_before_execution_toctou`、`toctou_tamper_between_hash_verification_and_call_is_rejected`、撤销/重启/行为矩阵等测试）。
- `git diff --stat 9d13262 925d85a -- crates/eb-kernel` 输出为空：**零 `crates/eb-kernel` diff / 零 wire schema 改动**。
- 首次只读挂载运行失败（116 passed / 47 failed / exit 101）根因是测试夹具对只读 `/work` 下文件执行 chmod/write，并非产品缺陷；改为复制到可写容器工作目录后全绿，初始失败日志保留作根因证据，不当作 flake 重跑。
- 未做 EvoBuddy E5 新鲜 UI 实跑（见 §5.1）。

### 6.3 变异测试

6 项变异（m1–m6，含 21-r1 Major-1 拒绝重放修复的 m4–m6 变异抽测）全部被目标回归测试捕获并成功还原，详见 §3.3 与 `experiments/m1/results/mutations/summary.json`（满足 ≥3 要求）。

---

## 7. 清理与交付核对

- 清理使用显式固定路径/固定容器名（`experiments/m1/egress-whitelist/container/run_container_probe.py`、`experiments/m1/restart-probe/run_container_restart_probe.sh`）；未使用动态 `rm -rf` 通配。
- `git status` 中无 `.qoder/`、`.workmux*` 等本地工具配置；证据文件均为预期归档。
- 本分支提交为本地 commit，未 push；不声称已推送。
- 验收对照：
  - 出口阶段 1+2：`probe_phase.json` + `deny_evidence.json`/`deny_raw.log` 原始证据与 schema v3 双哈希/真实窗口/活体环境重观测 → 阶段 2 `OVERALL=pass`；阶段 1 `pending_evidence`（按两阶段语义，非失败）。
  - 审批语义：A1–G6/F1/F2 回归测试、grant 兑换、租约 begin/revoke/settle 例外/TOCTOU 重检、幂等/审计/重启持久化、业务拒绝持久化与重放形状、变异 ≥3（实际 6 项）已执行；Controller 实现边界与 Runner 未接线如实声明。
  - 三形态重启：容器版本三形态（含容器级整机重启）通过；Mars BLOCKED 标注与解锁路径保留，等价范围表见 §4.3。
  - 端到端链路：容器内带 M1 policy/grant 的 E2 正向替代链路测试通过（正向+恢复执行+反向+哈希一致+冲突提示）；E5 UI 明确列为边界，见 §5.1。
  - 全量测试：宿主/容器 164 passed / 0 failed / 1 ignored；git 状态与证据一致。
