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
  - `GET /v1/observability` 的 `alerts` 不含跨租户标识/告警 ID；`service_blocked` 为控制器全局状态（M2 既有的全局锁存设计，对所有租户写操作 fail-closed）。
- 运维侧 `GET /admin/v1/alerts`（仅 admin token 可达）可在 `blocked == true` 时读取全部告警（含系统级）。

### 1.2 A2 — `failure-audit.jsonl` 有界原子轮转
- 新增 `FailureAuditConfig { max_bytes, max_entries }` 与硬上限常量：
  - `max_bytes`: 默认 `1 MiB`，合法范围 `1024..=16 MiB`
  - `max_entries`: 默认 `512`，合法范围 `1..=4096`
  - 非法配置由 `FailureAuditConfig::validate()` / `DaemonConfig::with_failure_audit_config()` / `Authority::set_failure_audit_config()` fail-closed 拒绝。
- `append_failure_audit_entry` 在 `0600` 追加（若既存文件权限更宽则收紧至 `0600`；若文件末尾缺少 `\n` 则先补 `\n` 防止截断残行吞噬后续新告警）+ `sync_all()` 后触发 `rotate_failure_audit_if_needed`：
  - 超出 `max_bytes` 或 `max_entries` 时保留最新 N 行（**不区分 Ack 状态**；默认 512 可覆盖 256 条告警 × 2；单条超过 `max_bytes` 时原样保留，故 `max_bytes` 对单条记录为软上限）；
  - 写入同目录临时文件（`0600`）→ `sync_all()` → 原子 `rename` 覆盖 → `sync_all()` 父目录；
  - 轮转失败被捕获忽略，**绝不清除 `blocked` 锁存，也不丢失内存 `alerts`**；重启后 `load_failure_alerts` 正常回读。

### 1.3 A3 — `PolicyCeiling` 数值上限默认严格拒绝
- 在 `crates/evoremote-controller/src/approval.rs` 新增 `NumericCapMode`:
  - `NumericCapMode::StrictReject`（**默认**）：包声明 `grant_policy.max_ttl_seconds`、`resources.max_wall_clock_seconds`、`resources.max_tool_calls` 中任一项高于上级 ceiling 时，fail-closed 拒绝 `policy_ceiling_violation` 并落审计（不再静默 `min` 求交）。合法收紧（`<=`）通过。
  - `NumericCapMode::IntersectMin`（**显式 opt-in 开关**）：仅在通过 `DaemonConfig::with_numeric_cap_mode(NumericCapMode::IntersectMin)` 或 `Authority::set_numeric_cap_mode(...)` 显式开启时保留旧静默 `min` 求交语义。
- 上下级 ceiling 叠加（`intersect_ceilings`）强制使用 `StrictReject`（冲突返回 `policy_ceiling_conflict`）。
- 既有 A2 回归（`m2_controller_hardening.rs` `c2` 步骤与 `approval.rs` 单测）显式 opt-in `IntersectMin` 保留全部原断言，未弱化。

### 1.4 A4 — 运维侧 PolicyCeiling 注册与查看入口
- `DaemonConfig` 新增 `admin_tokens`（哈希存储，默认空 → fail-closed `401`，且未配置与错误令牌返回统一 `401` 文案，不向匿名方披露配置状态）；设备令牌与配对令牌**不能**访问 `/admin/v1/*`。
- 新增 `ADMIN_ROUTES`（不暴露在 `/v1/capabilities` 或任务包接口中）：
  - `GET /admin/v1/policy-ceilings`（支持 `?tenant_id=` 过滤）：只读列出已注册 ceiling（`ceiling_id`/`tenant_id`/`scope`/`policy_digest`/`registered_at_unix_ms`/`note`）。
  - `POST /admin/v1/policy-ceilings`：`deny_unknown_fields` 校验 `tenant_id`、`scope`（`tenant` 或 `{"task": "<id>"}`）、`ceiling_id`（1..=128 `[A-Za-z0-9._-]`）、`note`（≤512 字节）、`policy`（经 `parse_bounded_policy` + `validate_policy` + 租户 ceiling 一致性检查）。
    - 已认证且携带合法 `tenant_id` 的所有拒绝（`ceiling_id`/`note`/`scope`/`task_id`/`parse_bounded_policy`/`validate_policy`/`policy_ceiling_limit_reached`/`policy_ceiling_conflict`）均落 `policy_ceiling_register` `Rejected` 审计；成功落 `Applied` 审计并持久化于 `authority.json` 跨重启生效。
    - 未认证（401）、超大 body（413）、非法 JSON 或缺失/非法 `tenant_id`（400）在进入租户作用域审计前拒绝，防止无作用域/未认证请求无限增长审计日志。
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
- Rust 模块：`crates/evoremote-controller/src/profile.rs`（`ProfileMatrix`、`ProfileEntry`、`UpgradeRollbackChecklist`、`validate`、`validate_for_admission`），复用 `production.rs` 导出的 `pub(crate)` ASCII/CJK 禁词集。
- 离线脚本：`deploy/profile-matrix-gate.py`（仅标准库，支持 `--matrix`、`--admit <id>`、`--upgrade`、`--self-test`）。
  - 与 Rust 对齐：严格 `int` 拒绝 `bool`/`float`、`max_concurrency` 上界 `u32::MAX`、目录 UTF-8 字节长度 ≤4096、禁止嵌套目录、`allowed_secret_namespaces` 非空数组且禁 `"*"`、`object_pairs_hook` 拒绝重复 JSON 键、`user` 忽略大小写/空白/前导零拒绝 root/UID 0、`protocol_version` 严格正整数、`egress_whitelist` 严格 `host:port`（禁 `*`/CIDR）、`doc_ref` 精确匹配 `docs/24-m2-security-gates.md`、`validate_for_admission` 同时要求 `admission_status == admitted`。
  - 自测结果：`profile-matrix-gate self-test: PASS (25 assertions)`（动态计数）。
- **门禁性质披露**：条件化措辞检查为黑名单 lint（可被零宽空格/意译/繁体绕过），不是形式化语义保证；Python 门禁尚未接入 CI 自动执行（仓库无 `.github/workflows`）。
- **M2 遗留 ceiling 升级说明**：M2 下若已持久化"数值宽松"的 task ceiling（当时被静默求交），升级后 `folded_ceiling` 将返回 `policy_ceiling_conflict` 并 fail-closed 拒绝该任务的包准入；需由运维更新为不放宽租户上限的合规 task ceiling。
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
| 非安全操作审计元数据（`Applied` 且非受保护操作；注：终态任务的审批/授权/租约生命周期 `Applied` 审计按此类别随 `audit_retention_ms` 清理，`Rejected` 审计永不删除） | 中 | 本租户 `/v1/audit` | 随 `authority.json` `0600` | `audit_retention_ms`（默认 180d，范围 60s–3650d） | **已接入** |
| 持久化失败告警（`alerts`） | 中 | 本租户 `/v1/alerts` / 运维 `/admin/v1/alerts` | 内存 + `failure-audit.jsonl` `0600` 有界轮转 | `alert_retention_ms`（默认 30d，范围 60s–365d），**仅清理已确认告警**（清理时原子重写 `failure-audit.jsonl`，跨重启一致） | **已接入** |
| 诊断日志 / provider 原始状态导出 | 高（可能含凭据） | 无法安全导出时**阻塞**，不复制整个 HOME | 单独受控通道 | 待 M3 后续接线 | 待接线 |

### 3.2 可执行清理接口与不变量
- 配置：`RetentionGovernanceConfig`（`idempotency_retention_ms`、`audit_retention_ms`、`event_retention_ms`、`alert_retention_ms`、`dry_run`），非法值 fail-closed 返回 400。
- 入口：`Authority::run_retention_cleanup` 与运维路由 `POST /admin/v1/retention/cleanup`。
- 保证：
  - **persist-first & fail-closed**：有待删除告警时先原子重写 `failure-audit.jsonl`（失败返回 503 且不改内存/不提交审计）；再提交权威状态 `authority.json` 后裁剪内存告警；无任何删除时跳过 `commit_state` 避免空跑触发磁盘故障 503；`blocked == true` 时拒绝执行（含 `dry_run`）。
  - **幂等**：相同时间戳重复执行（含重启后）返回 0 删除量。
  - **严格租户作用域与计数完整**：`tenant_id` 作用域同时约束 `idempotency`、`approval_domain.idempotency`、`events`、`audits`、`alerts`；`by_tenant[t]` 含 `idempotency`/`approval_idempotency`/`events`/`audits`/`alerts` 五项；系统级告警清理计数单独列于 `removed.system_alerts`（`removed.alerts = sum(by_tenant[*].alerts) + removed.system_alerts`）。
  - **保护权威安全记录**：绝不删除 `AuditOutcome::Rejected`、`policy_ceiling_register`、`retention_cleanup`、`approval_idempotency_cleanup`、`source_release`、`commit`、`abort`、`unfreeze_source`、活跃任务事件/审计、未确认告警。
- **已知局限**：`commit_state` 按 `candidate.audits.last()` 推断单次提交的告警归属租户；若单次提交同时新增多租户审计，仅归属到最后一个租户。

---

## 4. 测试与变异验证

### 4.1 新增测试（`crates/evoremote-controller/tests/m3_b1_governance.rs` + `execution.rs` 单测）
- `alerts_are_strictly_isolated_per_tenant_and_no_existence_oracle`（含 8 线程 × 20 轮并发跨租户读隔离）
- `failure_audit_config_enforces_bounds_and_rotates_atomically`
- `policy_ceiling_strict_reject_denies_numeric_cap_relaxation_by_default`
- `admin_ceiling_routes_require_operator_auth_audit_and_persist_across_restart`
- `profile_matrix_and_upgrade_rollback_validation_fail_closed`
- `retention_cleanup_is_idempotent_per_tenant_preserves_security_records_and_validates_config`
- `alert_retention_cleanup_is_persistent_across_restart_and_fail_closed_on_rewrite_error`（r1：Major-C-1 / M12 / M13 / Minor-C-3）
- `failure_audit_append_recovers_from_truncated_tail_and_tightens_0600`（r1：Minor-A2-1 / Minor-A2-3）
- `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503`（r1：Major-A4-1 / M10 / M15 / M16 / M21 / 统一 401 / `ADMIN_ROUTES`）
- `intersect_ceilings_rejects_numeric_relaxation_even_under_intersect_min`（r1：Major-A3-1 / M8）
- `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope`（r1：Major-C-3 / M6a / M6b / M14 / M20 / M22）
- `profile_matrix_cross_check_strict_rules_and_admission_status`（r1：Minor-B / Minor-B-1）
- `execution::r1_retention_tests::retention_cleanup_scopes_approval_idempotency_protects_unfreeze_and_active_events`（r1：Major-C-2 / Minor-C-1 / M18）

### 4.2 全量测试结果
- 命令：`cargo test --workspace --no-fail-fast`
- 结果：**238 passed; 0 failed; 1 ignored**（r1 前基线 `231 passed; 0 failed; 1 ignored`，新增 **7** 个测试：6 集成 + 1 lib 单测）
- `deploy/profile-matrix-gate.py --self-test`：`PASS (25 assertions)`

### 4.3 变异验证（`/tmp` 副本执行，工作树零残留）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| M1–M5 | 原 PR 变异（租户隔离、轮转、StrictReject、admission、幂等清理） | `m3_b1_governance.rs` | **全部 RED** |
| M6a | 去掉 `Rejected` 审计保护 | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| M6b | 仅保留活跃任务保护 | 同上 | **RED (killed)** |
| M8 | `intersect_ceilings` 改为 `IntersectMin` | `intersect_ceilings_rejects_numeric_relaxation_even_under_intersect_min` | **RED (killed)** |
| M10 | `run_retention_cleanup` 跳过 `check_blocked` | `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503` | **RED (killed)** |
| M12 | 先裁剪内存告警再持久化 `authority.json` | `alert_retention_cleanup_is_persistent_across_restart_and_fail_closed_on_rewrite_error` | **RED (killed)** |
| M12b | 告警清理跳过重写 `failure-audit.jsonl` | 同上 | **RED (killed)** |
| M13 | 告警清理忽略 `acknowledged` | 同上 | **RED (killed)** |
| M14 | 去掉 `audit_retention_ms` 上界 | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| M15 | `validate_admin_ceiling_id` 恒 `Ok(())` | `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503` | **RED (killed)** |
| M16 | `note` 长度校验恒通过 | 同上 | **RED (killed)** |
| M18 | 事件清理忽略活跃任务 | `r1_retention_tests` | **RED (killed)** |
| M20 | 审计清理忽略 `tenant_scope` | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| M21 | `register_policy_ceiling` 顶部移除 `check_blocked` | 同上 | 等价变异（所有提交/拒绝审计路径均经 `commit_state` 返回 503） |
| M22 | `dry_run` 落入真实执行 | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| P18/P19/P23/P24 | Python 跳过 admission / conditional / container / digest | `profile-matrix-gate.py --self-test` | **全部 RED (killed)** |

---

## 5. 诚实未验证边界
- 所有验证均在 **本机 macOS** 完成；真实 Linux `ENOSPC`、磁盘满盘下的双写/轮转、真实 `RLIMIT`、多租户实机隔离与 Mars 真机验证均待 Mars 上电后复验。
- `opencode-v1` 真实容器镜像构建、签名、SBOM、漏洞门与强隔离（gVisor/Kata）尚未实测；当前 `deploy/profile-matrix.json` 为结构与门禁校验基线，准入状态保持 `blocked_pending_evidence`。
- 诊断日志独立保留管线、静态加密密钥轮转/KMS 集成与安全导出扫描器尚未接线。
- **本文档不宣称 M2 gate 已闭合**。
