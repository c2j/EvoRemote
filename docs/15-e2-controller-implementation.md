# E2 Controller 实施与验收记录（缺口 2）

- 日期：2026-12-22
- 分支：`c2j/e2-controller`（本文件与实现同批提交；不修改 EvoBuddy，不修改 EvoPlugin-Spec）。
- 范围：`docs/14-production-plan.md` §2 缺口 2——Controller 网络守护进程 + 执行权事务产品化（净新增核心逻辑），含 v1 包类目表/注册表状态闸门、四类失败语义、旧 epoch fence 链、五条 service-control-session 验收。
- 基线测试：`cargo test --workspace` 全绿：**88 passed / 1 ignored**（controller lib 55 passed + 1 ignored、`tests/e2_controller.rs` 21 passed、protocol 10 passed、doc-tests 2 passed）。新增测试为 21 个 E2 集成测试 + 1 个 registry 单元测试；其中 15-r1 复审修复新增 2 个回归/探针测试（`source_released_abort_is_rejected_by_transition_table_and_audited`、`unknown_top_level_package_key_is_rejected_category_with_priority`）；既有测试未删除，受新语义影响的断言已按新语义改写并加强（不弱化）。

## 1. 代码交付与职责

| 文件 | 内容 |
|---|---|
| `crates/evoremote-protocol/src/e2.rs` | E2 线类型：全部请求体 `#[serde(deny_unknown_fields)]`；`DevicePrincipal`/`RunnerPrincipal`（仅服务端构造、不可反序列化）；凭据/启动意图/派发/取消/审批/包 schema；`category_rules()` 与常量；`PACKAGE_SCHEMA_VERSION=1`，`CREDENTIAL_VERSION=1`，`CREDENTIAL_TTL_MS=300_000`，`RECOVERY_CREDENTIAL_TTL_MS=600_000`，`FREEZE_LEASE_MS=10_000`。 |
| `crates/evoremote-controller/src/registry.rs` | EvoPlugin-Spec PR#10 `host.invoke` 注册表镜像（8 条）：`schedule.schedule`、`secrets.put/delete/clear` 为 `mutation=true` 且 `status=candidate_not_open`（本批保持关闭）；`schedule.list/get`、`secrets.list/get` 为 `mutation=false`、`status=open_read_only`。`authorize()` 仅放行 open 条目。 |
| `crates/evoremote-controller/src/package.rs` | v1 包校验：拒绝类目优先拒绝（含未知顶层键）、必需类目缺失拒绝、`capture_id` 绑定与 barrier 摘要/区间一致性、显式 `tool_call_segment`、事件/secret refs/artifacts 内容约束、policy `host.invoke` 注册表闸门、`effect_confirmed=false` 进入 `needs_review`。 |
| `crates/evoremote-controller/src/execution.rs` | 净新增 `Authority` 权威执行权事务核心：flock 单 owner、persist-first（先原子写盘，失败回滚内存并锁存 blocked）、幂等键（租户作用域、fingerprint 内置、保留策略）、全部阶段转换经 `apply_phase`（SourceReleased 后 abort 由转换表允许检查拒绝，无直接 phase 赋值）、拒绝入审计、凭据校验、旧 epoch fence、启动意图、派发/事件/取消状态、控制会话、审批、心跳冻结/对账、上传分块与 validate。 |
| `crates/evoremote-controller/src/daemon.rs` | 仅 loopback 默认的 HTTP/1.1 + SSE 守护进程：设备/配对/Runner Bearer 鉴权；19 条外部路由 + 11 条内部 Runner 路由；查询 `/v1/capabilities` 暴露路由表/类目表/注册表/常量；通用阶段推进路径显式 404 `route_not_found`（`assert_no_generic_transition_route()` 测试锚定）。 |
| `crates/evoremote-controller/src/lib.rs` | 声明新模块；复用既有 flock/私有目录/原子持久化/审计/随机 token 辅助函数，未改动旧状态机测试语义。 |
| `crates/evoremote-controller/tests/e2_controller.rs` | 21 个端到端/并发/失败注入/复审回归测试（含全部验收）。 |

### 1.1 执行权权威记录与持久化

- `Authority::open_with_clock`：私有目录 + `acquire_owner`（flock `LOCK_EX | LOCK_NB`，持有者不 unlink 锁文件）→ 冲突返回 409 `owner_conflict`；每次打开生成新 `incarnation`，旧 incarnation 的 Runner 凭据全部失效（保留哈希记录用于拒绝与审计）。
- `commit_state(candidate)`：**persist-first**。先写私有临时目录 + fsync + rename 原子替换 `authority.json`，成功后才 `self.state = candidate`；失败则内存不改、`blocked=true`，本次返回 503 `persistence_failed`（`authoritative_state_required=true, details.blocked=true`），后续写操作 503 `service_blocked`。重启后由磁盘权威状态恢复，不出现半提交。
- 幂等：`idempotency` 与变更同事务持久化；按 `(tenant_id, key)` 查找，fingerprint 含 operation/migration/body；精确重放返回已存响应，同 key 不同内容返回 409 `idempotency_conflict`；带保留期清理；跨重启稳定。
- 转换纪律：业务阶段转换统一走 `apply_phase`（查转换表）；拒绝路径经 `reject_audited` 持久化 `rejected:<code>` 审计后返回协议错误；不提供通用阶段推进网络 schema/路由。
- SourceReleased 后 abort：`MigrationPhase::allows` 不允许 `SourceReleased -> Aborted`（protocol `released_source_is_never_aborted_on_any_path`），因此走常规允许检查返回 409 `not_abortable` 并落审计，不直接赋值 phase、不签发 recovery credential，phase/state_version/owner/fence 保持不变；SourceReleased 前 abort 仍经 `apply_phase` 正常进入 `Aborted`。

## 2. 四类失败语义：唯一且确定性的协议结果

| 失败语义 | 触发/行为 | 唯一确定性协议结果 | 回归测试 |
|---|---|---|---|
| 1. commit/abort 并发竞争 | 权威存储互斥裁决；SourceReleased 后转换表仅允许 commit，abort 禁止且落审计；同一迁移只有一个逻辑 applied 阶段转换赢家 | SourceReleased 后：commit 赢家 200 `committed`，abort 落败 409 `not_abortable`；审计含 `rejected:not_abortable`，且仅 commit 有 applied 阶段转换记录（SourceReleased 前 abort 仍经 `apply_phase` 允许，commit 拒绝 409 `not_committable`） | `failure_semantic_commit_abort_race_single_winner_and_audited_loser`（12 轮双线程 barrier 竞争，commit 确定赢）；`failure_semantic_multi_condition_concurrency_unique_result`（8 线程不同幂等键/多条件竞争，最终阶段唯一 `committed`、唯一 applied 阶段转换赢家、全部落败者审计）；`source_released_abort_is_rejected_by_transition_table_and_audited` |
| 2. 持久化失败 | 先持久化后应用；rename 失败（以目录占用状态文件注入）不假装成功、不回写内存、锁存显式 blocked | 本次：503 `persistence_failed`（`authoritative_state_required=true, details.blocked=true`）；状态保持原 phase/version/无启动意图；重试/后续写：503 `service_blocked`；恢复文件并重启后为失败前持久状态 | `failure_semantic_persistence_failure_rolls_back_and_blocks_explicitly` |
| 3. commit 成功但回复丢失 | 客户端丢弃 commit 响应后，按 `GET /v1/migrations/{id}` 权威状态裁决；源端 fence 保持 Active（不解除）；不本地重放执行/不重复提交 | GET：200 `phase=committed`，fence 仍 Active；换幂等键重放凭据：409 `credential_replayed`；尝试 unfreeze：409 `source_unfreeze_denied` | `failure_semantic_commit_reply_lost_resolves_by_authoritative_get_and_keeps_fence` |
| 4. 启动成功但确认丢失 | 启动意图 `Issued`→`ClaimedUnknown` 后确认未达；客户端/服务端不创建第二个 writer，先冻结新副作用，按稳定 attempt ID/platform instance 身份对账 | 未确认时 dispatch：423 `start_unknown_frozen`；错误 epoch/身份对账：409 `epoch_fenced`/`second_writer_denied` 且保持冻结；同一身份 `ack_start(confirmed_resumed=true)` 后才 `Resumed` 并可对账解冻 | `failure_semantic_start_confirmation_lost_reconciles_by_attempt_identity` |

四类结果唯一性总表测试：`four_failure_semantics_produce_unique_deterministic_protocol_results`，断言 4 个不同 error code（`not_abortable` / `persistence_failed` / `credential_replayed` / `start_unknown_frozen`）与 3 个状态类（409/503/423）。

## 3. 旧 epoch fence 链（E7-min/M1 Controller 侧）

- **源端停止证明**：`source-release` 要求 `stop_proof_digest` 为合法 sha256，且 `source_runner_id/source_epoch/manifest_digest` 与迁移、已验证包一致；非法字段返回 409 `source_release_invalid` 并审计；重复 stop proof 返回 `source_release_replayed`。
- **持久 fence**：`source-release` 在与 phase 变更同一持久事务中写入 Active `FenceRecord`（绑定 tenant/task/execution/migration/fenced_epoch=`source_epoch`）。
- **新 epoch commit**：`commit` 校验 Ready 凭据（版本/跨任务/跨 epoch/签发与请求 epoch、存储内容一致、未消费、未过期、manifest/image/policy/runner/attempt/platform 绑定）；同事务写入 owner/epoch+1/attempt/platform 绑定/`StartIntent(Issued)`，并把旧 epoch fence 更新为 `superseded_by_new_epoch`。
- **旧 epoch 写拒绝**：旧 epoch 的 `claim_start`/`ack_start`/`dispatch`/`report_event`/`report_cancel_status` 全部 409 `epoch_fenced` 并审计，旧事件不进入任务事件流；已消费凭据重放 `credential_replayed`。
- **SourceReleased 后禁止 abort（首期回退）**：`released_source_is_never_aborted_on_any_path` 与转换表禁止 `SourceReleased -> Aborted`；abort 走常规允许检查返回 409 `not_abortable` 并落审计，phase/state_version/owner 不变，不签发 recovery credential，fence 保持 Active（docs/01 §10.4 的“无法实现证明则首期禁止该阶段自动解除 fence、人工处理”回退）。无 recovery credential 时 `UnfreezeBody` 返回 409 `source_unfreeze_denied`；被拒 abort 不消耗凭据，Ready 凭据仍可正常 commit 将 fence 标注 `superseded_by_new_epoch`。
- **反向迁移**：`reverse-migrations` 要求最新迁移 `Resumed` 且远程 owner；反向 commit 创建新 owner epoch（示例 1→2→3），`active_fenced_epochs=[1,2]`，epoch 2/1 写均被 `epoch_fenced` 拒绝。
- 回归：`old_epoch_fence_chain_rejects_writes_and_guards_unfreeze`、`source_released_abort_is_rejected_by_transition_table_and_audited`、`credential_and_source_release_evidence_validation`。

## 4. 五条 service-control-session 验收映射

| 验收 | Controller 可测行为 | 回归测试 |
|---|---|---|
| 1. commit 前目标无副作用 | 未 commit 时 target claim/ack/dispatch/event 被拒绝（`not_committed`/`not_committable`）；任务仍 ready/local/epoch1、无 start intent；freeze report `in_flight=[]` 且 `zero_increment_claim=false`；事件数不增、未注入事件；无 applied dispatch 审计，有 rejected 审计 | `acceptance_1_commit_pre_target_has_no_side_effects` |
| 2. 桌面退出不取消远程任务 | 控制会话关闭对已交接（source_released 且 Committed/Resumed）任务不取消、保留远程任务并审计 `control_session_close_remote_preserved`；无 cancel_requested 事件；关闭后远程 dispatch/event 仍被接受（resumed 与 committed 两流程） | `acceptance_2_desktop_exit_after_handoff_does_not_cancel_remote` |
| 3. 未交接本地任务遵循 #55 退取消 | 控制会话关闭时未 source_release/非终态且 owner=LocalRunner 的本地任务置 cancel requested、写 `cancel_requested` 事件原因 `control_session_closed_local_task_55_default` 与 session_id，审计 applied；重关闭幂等 replay | `acceptance_3_unhanded_local_task_obeys_cancel_on_control_session_exit` |
| 4. Controller 故障冻结/取消/恢复 | 10s lease 边界：`last_heartbeat+10_000` 仍可 dispatch，+1ms 后 423 `runner_frozen`；持续负载探针 8 线程×8=64 并发全 423、0 接受；按资源类记录 in-flight（terminal 2/bg 1/io 1）且冻结时 `effect_status=unknown_requires_review`、`stop_evidence_available=false`、`zero_increment_claim=false`；取消状态 requested→acknowledged→exit_confirmed/exit_unconfirmed 检查；心跳过期后保持冻结不自动清除；错误 epoch/instances 对账拒绝且保持冻结；仅正确权威对账清除冻结；拒绝/对账审计齐全 | `acceptance_4_controller_failure_freezes_runner_and_verifies_cancel_and_recovery` |
| 5. Controller 重启无双 writer | 重启后旧 Runner token 401 `runner_credential_rejected` 且审计；同 Runner 重注册得到新 token/incarnation；重启后冻结与活跃操作/取消检查保持；同 attempt/platform/epoch 新 token 对账恢复后 dispatch 接受；入侵者/其他 platform 的 claim/ack/dispatch/reconcile 全 409 `second_writer_denied`；旧 epoch 写 409 `epoch_fenced`；旧 token 仍 401；fence 持久为 [1] | `acceptance_5_controller_restart_rejects_old_credentials_and_prevents_second_writer` |

单 owner 锁回归：`authority_owner_lock_prevents_two_controllers`（第二 Authority/daemon 409 `owner_conflict`/启动失败；关闭后释放）；既有 `probe13_concurrent_acquire_never_yields_two_live_owners`（16 线程×1200 轮）、`lock_is_released_when_the_holder_is_killed`（SIGKILL 后 flock 内核自动释放）在本次 `cargo test --workspace` 中复跑通过。

## 5. v1 包类目表与注册表状态闸门

### 5.1 包类目（`category_rules()`，与 `docs/14` 表逐条对应）

| 类目 | 处置 | 权威来源 | 缺失行为 |
|---|---|---|---|
| manifest | required | `eb-handoff-packager` | reject_import |
| task_state | required | `desktop-task-state-whitelist` | reject_import |
| provider_state | required | `session-portability-adapter` | reject_import |
| workspace | required | `quiescent-snapshot` | reject_import |
| policy | required | `desktop-policy-export` | reject_import |
| secret_refs | optional | `source-packager-secret-refs` | legal_no_injected_secret |
| artifacts | optional | `session-portability-artifacts` | legal_empty_artifact_set |
| events | required_with_explicit_empty_segment | `source-event-stream` | reject_import_without_explicit_empty_segment |
| pid/process_handle/approval_responder/socket/home 等 | rejected | none | present_means_reject |

- 拒绝类目与未知顶层键先于其他校验拒绝（`rejected_category`）：未知顶层键（如 `future_category`）即使同时缺失必需类目也优先返回 `rejected_category` 并带该键名；顶层已声明键之外一律拒绝；嵌套未知字段与根非对象仍为 `malformed_package`；未声明显式 `tool_call_segment`（即使空段）拒绝 `invalid_category_content`。
- barrier：`capture_id` 在 manifest/provider_state/workspace/events 一致；workspace/provider/events 摘要与 barrier 对应摘要相等且为合法 sha256；事件区间 `[from,to)` 等于 barrier 且非空。
- 内容校验：工具调用需 `tool_call_id` 非空；`effect_confirmed=false` 计 `needs_review` 并进入 `NeedsReview`（不签发 Ready 凭据）；`retry_allowed=false` 计入 non-retryable 数；secret_refs 只允许引用条目；artifact 逻辑路径相对且禁 `..`、sha256 合法；policy_version 与迁移一致；请求 `host.invoke` 必须通过注册表状态闸门。
- 回归：`package_v1_category_table_and_barrier_rules`、`unknown_top_level_package_key_is_rejected_category_with_priority`、`package_upload_and_validate_pipeline_categories_and_registry`（含 HTTP 管线未知顶层键 422 `rejected_category` 探针）、`upload_chunks_are_idempotent_bounded_and_conflict_checked`。

### 5.2 `host.invoke` 注册表（EvoPlugin-Spec PR#10）

| service.method | capability | mutation | status |
|---|---|---|---|
| schedule.schedule | schedule.write | true | candidate_not_open |
| secrets.put | secrets.own | true | candidate_not_open |
| secrets.delete | secrets.own | true | candidate_not_open |
| secrets.clear | secrets.own | true | candidate_not_open |
| schedule.list | schedule.read | false | open_read_only |
| schedule.get | schedule.read | false | open_read_only |
| secrets.list | secrets.own | false | open_read_only |
| secrets.get | secrets.own | false | open_read_only |

`/v1/capabilities` 返回同一表；`mutation=true` 四条在本批保持关闭，包 validate 请求它们返回 422 `package_rejected` / `host_invoke_gated`；未知方法同样拒绝。

## 6. 验证环境、容器复跑与 Mars 阻塞说明

### 6.1 本机与容器事实

| 项 | 值 |
|---|---|
| 主机 | macOS 27.2.1 arm64（Darwin 27.2.0） |
| 主机工具链 | rustc 1.100.0 / cargo 1.100.0 |
| Docker | daemon 可用；镜像 `evoremote-rust:bookworm`（ID `3ee0639f3a07`），容器内 rustc 1.100.1 / cargo 1.100.1；另有 `rust:bookworm` |
| 容器复跑命令 | `docker run --rm -v "$PWD":/work:ro -w /work -e CARGO_TARGET_DIR=/tmp/evoremote-target evoremote-rust:bookworm cargo test --workspace` |
| 容器结果 | 退出码 0；`55 passed + 1 ignored`（controller lib）、`21 passed`（E2）、`10 passed`（protocol）、`2 passed`（doc-tests），合计 **88 passed / 1 ignored** |
| 宿主机复跑 | `cargo test --workspace`：**88 passed / 1 ignored** |

### 6.2 Mars 阻塞标注

**Mars 未执行（BLOCKED）**：本环境无法访问 Mars 主机/远端环境，未做 Mars 侧运行验证，不声称 Mars 通过。仅完成本机 macOS 与本地 Docker（Linux bookworm 用户态）验证。Mars 侧验证（含 VM/宿主机编排重启与交叉主机行为）保留为显式待办，不得以本地验证替代或静默降级。

### 6.3 等价范围表

| 验证维度 | 本机 macOS / Docker 容器覆盖 | 与 Mars 的等价范围 | 边界/不等价项 |
|---|---|---|---|
| Controller 协议/鉴权/事务/审计逻辑 | 覆盖（本机 + 容器全量测试） | 等价（同一 Rust 源码） | Mars 运行环境差异未验证 |
| 进程重启（Controller 重启、旧 token 失效、fence/状态恢复） | 覆盖（`acceptance_5` 进程内 shutdown/restart；容器测试覆盖进程级生命周期） | **容器重启 = 进程级语义 + 卷持久化**（数据目录持久化、原子 rename/fsync、单 owner flock） | **宿主机内核级语义为 Mars-only**（VM/宿主机编排重启、真实网络跨主机、宿主内核/文件系统差异） |
| 文件系统原子持久化与临时目录 | 覆盖（容器 overlayfs/卷 + `/tmp`） | 进程级持久化语义等价 | Mars 宿主文件系统行为未验证 |
| flock 与 SIGKILL 释放 | 覆盖（`lock_is_released_when_the_holder_is_killed`、`probe13` 16×1200 在容器通过） | 同一 Linux 内核 flock 语义（容器共享宿主 Linux 内核） | 真实 Mars 宿主/VM 跨重启编排与 fs 特性未验证 |
| 跨主机/多机部署 | 未覆盖 | — | Mars-only，待补 |

## 7. 变异测试（阳性对照，全部在固定 `/tmp` 副本执行）

副本路径（固定显式路径）：`/tmp/evoremote-e2-mutation-fixed`，独立构建目录 `/tmp/evoremote-e2-mutation-target`（从当前工作树复制，排除 `.git`/`target`/本地工具目录；变异源码只在 `/tmp` 副本，且不共享工作树 target 缓存）。每项改回旧/坏实现后运行对应回归测试，确认测试真实失败（本轮 15-r1 修复后复跑）：

| 编号 | 变异（注入缺陷） | 目标测试 | 结果 |
|---|---|---|---|
| M1 | 禁用 dispatch 的旧 epoch 守卫（`body.execution_epoch != owner` 与 `is_epoch_fenced` 整体短路） | `old_epoch_fence_chain_rejects_writes_and_guards_unfreeze` | FAILED：旧 epoch dispatch 返回 200 `accepted_in_flight`（预期 409 `epoch_fenced`） |
| M2 | 去掉已消费凭据的 `credential_replayed` 区分（已提交态统一返回 `not_committable`） | `credential_and_source_release_evidence_validation` | FAILED：收到 409 `not_committable`（预期 `credential_replayed`） |
| M3 | 持久化失败仍应用内存并返回成功（破坏 persist-first/回滚/blocked） | `failure_semantic_persistence_failure_rolls_back_and_blocks_explicitly` | FAILED：注入失败后返回 200 committed（预期 503 `persistence_failed`） |
| M4 | 禁用控制会话关闭时的本地未交接任务取消 | `acceptance_3_unhanded_local_task_obeys_cancel_on_control_session_exit` | FAILED：取消列表断言失败 |
| M5 | 禁用冻结态 dispatch 拒绝（`if frozen` 短路） | `acceptance_4_controller_failure_freezes_runner_and_verifies_cancel_and_recovery` | FAILED：冻结后 dispatch 返回 200（预期 423 `runner_frozen`） |
| M6 | `try_flock_exclusive` 恒返回 `Acquired`（不实际 flock） | `authority_owner_lock_prevents_two_controllers` | FAILED：第二 Authority 未返回 `owner_conflict` |

变异 6/6 均被测试捕获（>=3 要求满足）。测试语义未弱化：既有测试保留；并发测试断言按 SourceReleased 后禁止 abort 的新语义明确化并加强，新增回归测试覆盖并发唯一赢家、审计、持久化失败回滚/阻塞、fence 链、租户隔离、未知字段拒绝等。

## 8. 与 EvoBuddy `eb-kernel` 的对照（AGENTS.md 第 17/18 条）

只读核对路径：`/Users/c2j/orca/workspaces/EvoBuddy/e1-handoff/crates/eb-kernel/src/kernel.rs` 与 `store.rs`；未修改 EvoBuddy 任何文件。

### 8.1 已逐行核对的路径（行号为该只读工作树当前文件）

- `create_run`（kernel.rs 547–596）：require_control/live；`with_store(idem_lookup)` 预查 → 匹配 owner 则 replay 否则 conflict；锁内 push `RunRecord` + `idem_insert` + `persist`；随后 emit 事件与 audit。
- `add_task`/`add_task_with`（598–691）：require_control/live/run owner；终态 run 拒绝；idem 预查；依赖校验；锁内 push `TaskRecord` + `idem_insert` + `persist`；emit/refresh/audit。
- `dispatch`/`dispatch_batch`（695–744）：plan 所有 intent 先持久化，再 start；逐个审计。
- `plan_dispatch` 全文（747–1112）：idem 预查；锁内读取 run/task/legacy grant 校验（scope status、confirmed_scope、path_prefix 归一化包含性）；能力/目录准入与 quota；锁内重查 task Ready；legacy grant 重读；push dispatch/worker、task→InProgress、attempts+1、legacy confirmation 消耗与 Approval 记录；`idem_insert`；`persist`；emit。
- `start_dispatch`（1114–1215）：spawn 前 intent 已持久；handle 先注册；锁内 dispatch Intent→Starting→Running、worker Registered→Running、`persist`；异常/cancel 分支；`persist` 失败路径未单独回滚。
- legacy grant：`migrate_legacy_plan_grant`（1880–1935）、`confirm_legacy_grant_scope`（1937–1986）、`revoke_legacy_grant`（1988–2020）、`legacy_grant_refusal`（4718–4725）、`allocate_worktree` legacy_prefix 读取（2120–2165）、`granted_scope_covering`（4407 附近）。
- `store.rs`：`persist`（326–337）、`append_event`（339–359）、`idem_lookup`/`idem_insert`（368–375）、legacy grant/run/task/dispatch/worker/approval 访问器（407–430）。

### 8.2 未完整核对的部分（如实标注）

- `kernel.rs` 其余大段未作为本次对照范围：审批生命周期（审批请求/回答/过期）、message/question 路径、cancel/shutdown/worker 事件驱动与 settle、worktree 分配完整实现、`Kernel` 构造/恢复与锁加载、错误类型/转换表模块。
- `approvals.rs`（`scope_widening`/`legacy_baseline_scope`/`ApprovalScope::matches`）只通过调用点读取，未逐行审阅；`worktree.rs`、`store.rs` 的打开/加载/事件重放完整逻辑未逐行审阅。
- 未在 eb-kernel 中做运行验证，仅静态只读对照。

### 8.3 对照结论与如实报告的 eb-kernel 侧问题（不修改 EvoBuddy，报 Coordinator 记入 backlog）

1. **persist 前内存已修改（对照 AGENTS.md 第 9 条 persist-first）**：`create_run`、`add_task_with`、`plan_dispatch` intent 段、`start_dispatch`、`fail_dispatch`、`confirm_legacy_grant_scope`、`revoke_legacy_grant` 等均在 `store.persist()?` 前直接改写 `store.state`（push 记录/改 status/消费 legacy grant/插入幂等键）。若 `persist` 返回 `Err`，错误返回调用方但内存状态已变更，后续同进程请求可能基于未持久状态继续裁决，形成“内存成功、磁盘旧态”分叉。
2. **幂等查找与插入分离锁（竞态窗口）**：`create_run`、`add_task_with`、`plan_dispatch`、`migrate_legacy_plan_grant` 用 `with_store(|s| s.idem_lookup(...))` 在独立锁获取中预查，之后再取写锁执行实体插入 + `idem_insert` + `persist`；写锁内未再次检查同一幂等键（dispatch 只重查 task status）。并发同 key 请求可同时通过预查，产生重复实体或后写覆盖幂等映射；与 `plan_dispatch` 注释中“intent lock 内重查 task status”相比，幂等键本身未在锁内重查。
3. **`start_dispatch` spawn 后 persist 失败路径**：`factory.spawn` 成功并注册 handle 后，锁内状态转换/`store.persist()?` 若失败会提前返回，尚未取消 handle 或启动 driver 线程，存在已启动 backend 未被接管/回收的风险（仅静态观察，未运行验证）。
4. **持久化临时文件**：`Store::persist` 使用固定 `state.json.tmp` 明文临时名，且只 fsync 临时文件、未显式 fsync 父目录；与 AGENTS.md 第 9 条“state.tmp 用 0700 私有随机目录”要求不一致（数据目录本身私有性取决于上层初始化，未逐行核对）。

以上问题仅报告，不修改 EvoBuddy；EvoRemote 侧对应实现均采用 persist-first + 失败锁存 blocked/回滚、克隆候选再提交、同锁内幂等与变更同事务写入、私有随机临时目录持久化。

## 9. 交付核对清单

- 四类失败语义均有命名回归测试且协议结果唯一确定（§2，测试 4 项 + 汇总唯一性断言）。
- 多条件并发唯一结果测试：`failure_semantic_multi_condition_concurrency_unique_result`。
- 旧 epoch fence 链（源停止证明/持久 fence/新 epoch commit/旧 epoch 写拒绝/解冻保护/反向迁移）：§3。
- 五条 service-control-session 验收各有 Controller 行为与测试：§4。
- 包 v1 类目表/注册表状态闸门：§5。
- 全量测试本机与容器均 88 passed / 1 ignored；新增 21 个 E2 集成测试 + 1 个 registry 单元测试（较上一轮 +2 回归/探针测试），既有测试未弱化。
- 变异测试 6 项全部捕获：§7。
- Mars 离线已显式标注 BLOCKED 与等价范围表：§6。
- eb-kernel 已逐行核对已阅路径并如实标注未阅部分及侧问题：§8。
- 15-r1 复审 P1/P2 修复与红→绿证据见 §10；仓库本地提交，不 push。

## 10. 15-r1 复审修复记录（P1/P2）

- **P1（SourceReleased 后 abort 绕过转换表）**：根因是 `Authority::abort` 存在 SourceReleased 专用分支，直接执行 `migration_mut.phase = MigrationPhase::Aborted`，绕过 `MigrationPhase::allows`/`apply_phase` 且与 protocol `released_source_is_never_aborted_on_any_path` 矛盾。修复：删除该专用分支及 recovery credential 签发逻辑；SourceReleased 后 abort 走常规 `allows` 检查拒绝 409 `not_abortable` 并落 `rejected:not_abortable` 审计，不改变 phase/state_version/owner，fence 保持 Active，不签发 recovery credential。新增回归 `source_released_abort_is_rejected_by_transition_table_and_audited`（含状态不变、审计、fence、unfreeze 拒绝、被拒后 commit 仍成功、SourceReleased 前 abort 仍正常 apply_phase）；同步更新 race/multi-condition/four-failure-semantics/old-epoch/commit-reply-lost 测试断言，均未弱化。
  - 红（修复前）：`source_released_abort_is_rejected_by_transition_table_and_audited` 失败——abort 返回 200，body phase=`aborted` 且含 `recovery_credential` / `recovery_credential_id`（预期 409 `not_abortable`）。
  - 绿（修复后）：该测试通过；`released_source_is_never_aborted_on_any_path` 等 protocol 转换表测试通过；全量 88 passed / 1 ignored。
- **P2（未知顶层键误归 malformed_package）**：根因是 `validate_package_bytes` 只显式检查 `REJECTED_CATEGORIES`，未知顶层键落到 serde `deny_unknown_fields` 被映射为 `MalformedPackage`。修复：增加顶层已知类目集合，在必需类目检查前将未知顶层键归为 `RejectedCategory` 并带键名，保留嵌套未知字段/非对象根为 `MalformedPackage`。新增探针 `unknown_top_level_package_key_is_rejected_category_with_priority`（未知键、与缺失必需类目优先级、嵌套/非对象边界），并在 HTTP 上传-validate 管线加入未知顶层键 422 `rejected_category` 断言。
  - 红（修复前）：`unknown_top_level_package_key_is_rejected_category_with_priority` 失败——`MalformedPackage`（预期 `RejectedCategory`）。
  - 绿（修复后）：两个探针及包校验/管线测试通过；`package_v1_category_table_and_barrier_rules` 更新为更严格断言。
- 验证：宿主与 Docker（`evoremote-rust:bookworm`）`cargo test --workspace` 均 **88 passed / 1 ignored**；既有 6 项变异在 `/tmp/evoremote-e2-mutation-fixed` + `/tmp/evoremote-e2-mutation-target` 复跑仍 6/6 被捕获（§7）。

## 11. 15-r2 复审非阻塞项清理

- **文档措辞更正**：将“既有测试未删改”改为如实表述——既有测试未删除；15-r1 对受 SourceReleased 后禁止 abort 新语义影响的测试断言做了改写并加强，而非保持原样不改。
- **不可达 recovery credential 校验路径清理**：`Authority::abort` 不再签发 recovery credential 后，`unfreeze_source` 中凭据比对/过期/fence 绑定分支不可达。现流程：迁移不存在 404 `migration_not_found`（审计）→ Runner 身份不匹配 409 `source_unfreeze_denied` → 非 Aborted 阶段 409 `source_unfreeze_denied`（带 phase）→ Aborted 直接 409 `source_unfreeze_denied`（`no recovery credential for migration`）；不修改 fence/phase/state_version，不产生 `source_unfrozen` 事件。移除 `StoredRecoveryCredential` 与 recovery credential 状态读写；`AuthorityMigration.recovery_credential`、`FenceRecord.recovery_credential_id`、`AuthorityState.recovery_credentials` 仅保留为跳过序列化的旧状态兼容字段（旧 `authority.json` 可加载，重写后不再输出），`migration_view` 仍输出 `"recovery_credential_id": null`，线类型 `RecoveryCredential`/`UnfreezeBody` 保留。
- **回归测试**：`source_unfreeze_is_denied_without_issued_recovery_credential_and_fence_stays`（dummy/不匹配/过期凭据、身份不匹配、迁移不存在、Released 与 Aborted 两种阶段、审计计数、fence 保持 Active、无 `source_unfrozen` 事件）；`legacy_state_with_recovery_credential_fields_loads_and_drops_them_on_rewrite`（注入旧字段后重启可加载且重写后移除）。
