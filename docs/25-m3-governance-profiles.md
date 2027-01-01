# EvoRemote M3-B1: Controller 安全补强、多 Profile 矩阵与数据治理

- 日期：2027-01-01
- 分支：`c2j/m3-b1-controller`（基线 `origin/main` `575efd3`，已含 PR#26/#27）
- 依据：[docs/23-m2-controller-hardening.md](23-m2-controller-hardening.md)、[docs/20-m3-production-expansion.md](20-m3-production-expansion.md)、[docs/14-production-plan.md](14-production-plan.md) §4 M3、[docs/01-architecture-and-handoff.md](01-architecture-and-handoff.md) §4 / §10.5、[docs/17-m1-approval-semantics.md](17-m1-approval-semantics.md) §3.3 A2
- **严格边界**：仅修改 `crates/evoremote-controller/`、`deploy/`（新增 `profile-matrix.json`、`upgrade-rollback-checklist.json`、`profile-matrix-gate.py`），并新增本文档。**未修改** `crates/evoremote-runner/`、`crates/evoremote-protocol/`、`docs/02-protocol.md`、`docs/21*`–`docs/24*`、`deploy/production-checklist.json`、EvoBuddy 仓库。

---

## 1. A. PR#27 复审高价值 Minor 闭合

### 1.1 A1 — Alerts 按租户作用域隔离
- `PersistenceFailureAlert` 新增 `#[serde(default)] pub tenant_id: Option<TenantId>`（向后兼容旧 `failure-audit.jsonl` 记录）。
- `Authority::commit_state` 自动从 `candidate.audits.last()`（当候选新增审计记录时）推断归属租户并写入 `tenant_id` 与 `scope = "tenant:<id>"`；无关联租户的系统级失败记为 `tenant_id: None` / `scope: "system"`。
- `GET /v1/alerts` 与 `POST /v1/alerts/{id}/ack` 严格按已认证设备令牌的 `device.tenant_id` 过滤：
  - 跨租户与无作用域系统告警对设备令牌不可见；
  - 跨租户 `ack` 返回 `404 alert_not_found`（无存在性 oracle）；
  - `GET /v1/observability` 的 `alerts` 仅基于本租户计数生成，不含跨租户标识或告警 ID。
- 运维侧 `GET /admin/v1/alerts`（仅 admin token 可达）可在 `blocked == true` 时读取全部告警（含系统级）。

### 1.2 A2 — `failure-audit.jsonl` 有界原子轮转
- 新增 `FailureAuditConfig { max_bytes, max_entries }` 与硬上限常量：
  - `max_bytes`: 默认 `1 MiB`，合法范围 `1024..=16 MiB`
  - `max_entries`: 默认 `512`，合法范围 `1..=4096`
  - 非法配置由 `FailureAuditConfig::validate()` / `DaemonConfig::with_failure_audit_config()` / `Authority::set_failure_audit_config()` fail-closed 拒绝。
- `append_failure_audit_entry` 在 `0600` 追加 + `sync_all()` 后触发 `rotate_failure_audit_if_needed`：
  - 超出 `max_bytes` 或 `max_entries` 时保留最新记录；
  - 写入同目录临时文件（`0600`）→ `sync_all()` → 原子 `rename` 覆盖 → `sync_all()` 父目录；
  - 轮转失败被捕获忽略，**绝不清除 `blocked` 锁存，也不丢失内存 `alerts`**；重启后 `load_failure_alerts` 正常回读。

### 1.3 A3 — `PolicyCeiling` 数值上限默认严格拒绝
- 在 `crates/evoremote-controller/src/approval.rs` 新增 `NumericCapMode`:
  - `NumericCapMode::StrictReject`（**默认**）：包声明 `grant_policy.max_ttl_seconds`、`resources.max_wall_clock_seconds`、`resources.max_tool_calls` 中任一项高于上级 ceiling 时，fail-closed 拒绝 `policy_ceiling_violation` 并落审计（不再静默 `min` 求交）。合法收紧（`<=`）通过。
  - `NumericCapMode::IntersectMin`（**显式 opt-in 开关**）：仅在通过 `DaemonConfig::with_numeric_cap_mode(NumericCapMode::IntersectMin)` 或 `Authority::set_numeric_cap_mode(...)` 显式开启时保留旧静默 `min` 求交语义。
- 上下级 ceiling 叠加（`intersect_ceilings`）强制使用 `StrictReject`（冲突返回 `policy_ceiling_conflict`）。
- 既有 A2 回归（`m2_controller_hardening.rs` `c2` 步骤与 `approval.rs` 单测）显式 opt-in `IntersectMin` 保留全部原断言，未弱化。

### 1.4 A4 — 运维侧 PolicyCeiling 注册与查看入口
- `DaemonConfig` 新增 `admin_tokens`（哈希存储，默认空 → fail-closed `401`）；设备令牌与配对令牌**不能**访问 `/admin/v1/*`。
- 新增 `ADMIN_ROUTES`（不暴露在任务包接口中）：
  - `GET /admin/v1/policy-ceilings`（支持 `?tenant_id=` 过滤）：只读列出已注册 ceiling（`ceiling_id`/`tenant_id`/`scope`/`policy_digest`/`registered_at_unix_ms`/`note`）。
  - `POST /admin/v1/policy-ceilings`：`deny_unknown_fields` 校验 `tenant_id`、`scope`（`tenant` 或 `{"task": "<id>"}`）、`ceiling_id`（1..=128 `[A-Za-z0-9._-]`）、`note`（≤512 字节）、`policy`（经 `parse_bounded_policy` + `validate_policy` + 租户 ceiling 一致性检查），成功与拒绝均落 `policy_ceiling_register` 审计，持久化于权威存储 `authority.json` 并跨重启生效。
  - `GET /admin/v1/alerts`：运维全局告警视图（`blocked == true` 时可读）。
  - `POST /admin/v1/retention/cleanup`：见 §3。

---

## 2. B. 多 Profile 矩阵与升级/回滚清单（docs/14 §4 M3、docs/01 §4）

### 2.1 首个 Profile 矩阵（`deploy/profile-matrix.json`）

| 字段 | `opencode-v1` 约定 |
|---|---|
| `image_digest` | 强制 `sha256:<64 lowercase hex>`（禁止可变 tag；当前为占位 digest，真实镜像构建后固定） |
| 基础环境 | `base_os: debian-bookworm`、`arch: x86_64`、`runner_version: 0.1.0`、`protocol_version: 1` |
| Agent/适配器/工具链 | `agent_version: opencode-acp-v1`、`adapter_version: eb-plugin-acp-agent-v1`、`toolchain_version: rustc-1.100.1` |
| 用户与环境 | `user: evoremote`（禁止 `root`/`0`）、`locale: C.UTF-8`、`path: /usr/local/bin:/usr/bin:/bin` |
| 目录约定 | 彼此独立的规范化绝对路径：`workspace: /work/workspace`、`state: /work/state`、`tmp: /work/tmp` |
| 容器隔离契约 | `non_root=true`、`read_only_root=true`、`no_new_privileges=true`、`docker_socket_mounted=false`、`host_home_mounted=false`、`host_pid_namespace=false`、`privileged=false` |
| 能力清单 | `native_resume=true`、`pause_quiesce=true`、`cancel_ack=true`、`exit_probe=true`、`max_concurrency=4` |
| **E4 spike 冻结能力实证（准入前置）** | `freeze_capability_evidence.status = pending_e4_spike`；**未提供 `verified` 实证（含引用路径、`sha256:` 摘要、`terminal_wait_and_kill_verified=true`、`process_tree_stop_verified=true`）时，`validate_for_admission` fail-closed 拒绝准入** |
| 网络出口 | `egress_profile_id: mars-prod-egress-v1`，白名单 `api.openai.com:443`、`api.anthropic.com:443` |
| 秘密注入范围 | 引用 `docs/24-m2-security-gates.md`；强制 `refs_only=true`、`bundle_values_forbidden=true`；命名空间 `evoremote/provider/opencode` |
| 当前准入状态 | `blocked_pending_evidence` |

后续扩展 profile（如 `codex-v1`、`claude-code-v1`）按同一 schema 登记并同样受 E4 spike 冻结能力实证准入门禁约束。

### 2.2 校验器（Rust + Python 双端 fail-closed）
- Rust 模块：`crates/evoremote-controller/src/profile.rs`（`ProfileMatrix`、`ProfileEntry`、`UpgradeRollbackChecklist`、`validate`、`validate_for_admission`）。
- 离线脚本：`deploy/profile-matrix-gate.py`（仅标准库，支持 `--matrix`、`--admit <id>`、`--upgrade`、`--self-test`）。
  - 自测结果：`profile-matrix-gate self-test: PASS (10 assertions)`。
- `deploy/upgrade-rollback-checklist.json` 校验规则：
  - `from_digest`、`to_digest` 必须为合法且不相同的 `sha256:` digest；
  - `quiesce_required=true`、`preserve_authoritative_state=true`；
  - `upgrade_steps`、`rollback_steps`、`verification_checks` 均非空且禁止条件化措辞（复用与 `production.rs` `restart_orchestration` 相同的 ASCII/CJK 禁词集）。
- 既有 `deploy/production-checklist.json` 未做破坏性修改，向后兼容。

---

## 3. C. 数据治理与可执行保留清理策略（docs/01 §10.5）

### 3.1 数据分类、加密、访问/导出与保存策略

| 数据类别 | 敏感度 | 访问/导出授权 | 权限/加密 | 默认保留 | 当前是否已接入清理 |
|---|---|---|---|---|---|
| 权威安全记录（迁移、fence、epoch、存活租约、pending 审批、policy ceiling、`Rejected` 审计） | 高（完整性关键） | 仅本租户只读审计 / 运维只读 | `0600` 持久化；传输层建议私有隧道 TLS | **永不自动删除** | **保护不删** |
| 幂等记录（`idempotency` / `approval_domain.idempotency`） | 中 | 内部重放去重 | 随 `authority.json` `0600` | `idempotency_retention_ms`（默认 24h，范围 60s–365d）；审批幂等遵循 B5 30d+终态 | **已接入** |
| 可回放任务事件（`events`） | 高（可能含代码/输出/秘密） | 本租户设备令牌 | 随 `authority.json` `0600`；脱敏不能保证彻底清除秘密 | `event_retention_ms`（默认 30d，范围 60s–365d），**仅清理终态任务** | **已接入** |
| 非安全操作审计元数据（`Applied` 且非受保护操作） | 中 | 本租户 `/v1/audit` | 随 `authority.json` `0600` | `audit_retention_ms`（默认 180d，范围 60s–3650d） | **已接入** |
| 持久化失败告警（`alerts`） | 中 | 本租户 `/v1/alerts` / 运维 `/admin/v1/alerts` | 内存 + `failure-audit.jsonl` `0600` 有界轮转 | `alert_retention_ms`（默认 30d，范围 60s–365d），**仅清理已确认告警** | **已接入** |
| 诊断日志 / provider 原始状态导出 | 高（可能含凭据） | 无法安全导出时**阻塞**，不复制整个 HOME | 单独受控通道 | 待 M3 后续接线 | 待接线 |

### 3.2 可执行清理接口与不变量
- 配置：`RetentionGovernanceConfig`（`idempotency_retention_ms`、`audit_retention_ms`、`event_retention_ms`、`alert_retention_ms`、`dry_run`），非法值 fail-closed 返回 400。
- 入口：`Authority::run_retention_cleanup` 与运维路由 `POST /admin/v1/retention/cleanup`。
- 保证：
  - **persist-first**：在克隆候选上计算清理并写入 `retention_cleanup` 审计，原子持久化成功后再更新内存与裁剪已确认内存告警；`blocked == true` 时拒绝执行。
  - **幂等**：相同时间戳重复执行返回 0 删除量。
  - **按租户计数**：`by_tenant` 明确记录每租户清理数量。
  - **保护权威安全记录**：绝不删除 `AuditOutcome::Rejected`、`policy_ceiling_register`、`retention_cleanup`、`approval_idempotency_cleanup`、`source_release`、`commit`、`abort`、`source_unfreeze`、活跃任务事件/审计、未确认告警。

---

## 4. 测试与变异验证

### 4.1 新增测试（`crates/evoremote-controller/tests/m3_b1_governance.rs`）
- `alerts_are_strictly_isolated_per_tenant_and_no_existence_oracle`（含 8 线程 × 20 轮并发跨租户读隔离）
- `failure_audit_config_enforces_bounds_and_rotates_atomically`
- `policy_ceiling_strict_reject_denies_numeric_cap_relaxation_by_default`
- `admin_ceiling_routes_require_operator_auth_audit_and_persist_across_restart`
- `profile_matrix_and_upgrade_rollback_validation_fail_closed`
- `retention_cleanup_is_idempotent_per_tenant_preserves_security_records_and_validates_config`

### 4.2 全量测试结果
- 命令：`cargo test --workspace --no-fail-fast`
- 结果：**231 passed; 0 failed; 1 ignored**（基线 `225 passed; 0 failed; 1 ignored`，新增 **6** 个集成测试）
- `deploy/profile-matrix-gate.py --self-test`：`PASS (10 assertions)`

### 4.3 变异验证（`/tmp` 副本执行，工作树零残留）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| M1 | `list_alerts` 移除租户过滤（`.filter(\|_alert\| true)`） | `alerts_are_strictly_isolated_per_tenant_and_no_existence_oracle` | **RED (caught)** |
| M2 | `append_failure_audit_entry` 禁用 `rotate_failure_audit_if_needed` | `failure_audit_config_enforces_bounds_and_rotates_atomically` | **RED (caught)** |
| M3 | `execution.rs` 恢复数值上限静默 `NumericCapMode::IntersectMin` | `policy_ceiling_strict_reject_denies_numeric_cap_relaxation_by_default` | **RED (caught)** |
| M4 | `ProfileEntry::validate_admission` 开头直接 `return Ok(());` | `profile_matrix_and_upgrade_rollback_validation_fail_closed` | **RED (caught)** |
| M5 | `run_retention_cleanup` 禁用过期幂等记录清理 | `retention_cleanup_is_idempotent_per_tenant_preserves_security_records_and_validates_config` | **RED (caught)** |

---

## 5. 诚实未验证边界
- 所有验证均在 **本机 macOS** 完成；真实 Linux `ENOSPC`、磁盘满盘下的双写/轮转、真实 `RLIMIT`、多租户实机隔离与 Mars 真机验证均待 Mars 上电后复验。
- `opencode-v1` 真实容器镜像构建、签名、SBOM、漏洞门与强隔离（gVisor/Kata）尚未实测；当前 `deploy/profile-matrix.json` 为结构与门禁校验基线，准入状态保持 `blocked_pending_evidence`。
- 诊断日志独立保留管线、静态加密密钥轮转/KMS 集成与安全导出扫描器尚未接线。
- **本文档不宣称 M2 gate 已闭合**。
