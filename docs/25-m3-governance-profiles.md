# EvoRemote M3-B1: Controller 安全补强、多 Profile 矩阵与数据治理

- 日期：2027-01-01（r1 修复同日；r2 修订 2027-01-02）
- 分支：`c2j/m3-b1-controller`（基线 `origin/main` `575efd3`，已含 PR#26/#27）
- 依据：[docs/23-m2-controller-hardening.md](23-m2-controller-hardening.md)、[docs/20-m3-production-expansion.md](20-m3-production-expansion.md)、[docs/14-production-plan.md](14-production-plan.md) §4 M3、[docs/01-architecture-and-handoff.md](01-architecture-and-handoff.md) §4 / §10.5、[docs/17-m1-approval-semantics.md](17-m1-approval-semantics.md) §3.3 A2
- **严格边界**：仅修改 `crates/evoremote-controller/`、`deploy/`（新增 `profile-matrix.json`、`upgrade-rollback-checklist.json`、`profile-matrix-gate.py`），并新增本文档。**未修改** `crates/evoremote-runner/`、`crates/evoremote-protocol/`、`docs/02-protocol.md`、`docs/21*`–`docs/24*`、`deploy/production-checklist.json`、EvoBuddy 仓库。

---

## 1. A. PR#27 复审高价值 Minor 闭合

### 1.1 A1 — Alerts 按租户作用域隔离
- `PersistenceFailureAlert` 新增 `#[serde(default)] pub tenant_id: Option<TenantId>`（向后兼容旧 `failure-audit.jsonl` 记录）。
- `Authority::commit_state` 自动从 `candidate.audits.last()`（当候选新增审计记录时）推断归属租户并写入 `tenant_id` 与 `scope = "tenant:<id>"`；无关联租户的系统级失败记为 `tenant_id: None` / `scope: "system"`。
  - 例外（r2 Minor-R2-3）：运维 ceiling 注册被拒后的审计持久化失败是控制器级故障而非该租户的故障，归属 `system`（`tenant_id: None`），不记到请求 body 中的租户（见 §1.4）。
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
- `DaemonConfig` 新增 `admin_tokens`（哈希存储，默认空 → fail-closed `401`）。**所有未通过 admin 认证的请求返回同一 `401` 文案** `unknown operator admin credential`：未配置 admin token、无 `Authorization` 头、非 Bearer / 畸形头、错误令牌、设备令牌、配对令牌，在全部 4 条 `/admin/v1/*` 路由上对调用方不可区分，不向匿名方披露配置状态（r1 只统一了"错误令牌"情形，无头部请求仍可区分是否配置 admin；r2 Minor-R2-10 补齐）。设备令牌与配对令牌**不能**访问 `/admin/v1/*`。
- 新增 `ADMIN_ROUTES`（不暴露在 `/v1/capabilities` 或任务包接口中）：
  - `GET /admin/v1/policy-ceilings`（支持 `?tenant_id=` 过滤）：只读列出已注册 ceiling（`ceiling_id`/`tenant_id`/`scope`/`policy_digest`/`registered_at_unix_ms`/`note`）。`policy_digest` 按持久化值原样列出，加载时不重新校验（r2 Minor-R2-12）：`authority.json` 若被带外改写，列表会显示过期 digest，但包准入按实际 policy 重新求值并 fail-closed（见 §2.2"M2 遗留 ceiling"）。
  - `POST /admin/v1/policy-ceilings`：`deny_unknown_fields` 校验 `tenant_id`、`scope`（`tenant` 或 `{"task": "<id>"}`）、`ceiling_id`（1..=128 `[A-Za-z0-9._-]`；空串与 129 字节各有回归，r2 M15b）、`note`（≤512 字节）、`policy`（经 `parse_bounded_policy` + `validate_policy` + 租户 ceiling 一致性检查）。body 先经 `parse_strict_value` 严格解析：**任意深度的重复键 → `400`**（含 `policy` / `scope` / `note` 这些自由 `Value` 字段内部；r2 Minor-R2-5 之前它们被 serde_json 按 last-wins 折叠，`{"max_ttl_seconds":100,"max_ttl_seconds":900}` 会注册 ttl=900）。
    - 已认证且携带合法 `tenant_id` 时，HTTP 层拒绝（`ceiling_id` 非字符串/空/>128/非法字符、`note` 非字符串/>512 字节、`scope` 非法、`task_id` 非法、`policy` 编码或解析失败、`policy_ceiling_limit_reached`、`policy_ceiling_conflict`）均**先持久化** `policy_ceiling_register` `Rejected` 审计，再返回原 4xx；成功落 `Applied` 审计并持久化于 `authority.json` 跨重启生效。
    - 审计持久化失败 → 返回 `503 persistence_failed`（`authoritative_state_required=true`）并锁存 `blocked`，不再用原 400 掩盖（r2 Minor-R2-3）；`blocked == true` 时此类 HTTP 层拒绝统一 `503 service_blocked`（此前返回 400 且不留审计）。
    - **不落审计的拒绝——精确边界（r2 Minor-R2-9）**。以下拒绝在任何租户作用域审计之前返回，因而不产生 `policy_ceiling_register` 审计：(a) 未认证 `401`；(b) 超大 body `413`；(c) `tenant_id` 缺失、非字符串或非法（`400`）；(d) 结构性拒绝 `400 invalid_request`：缺 `policy` / `scope` / `ceiling_id` 字段、未知字段、body 非对象（数组 / 字符串）、非法 JSON、任意深度重复键。回归测试对 (c)(d) 的每一类都断言"返回 400 且 Rejected 审计数不变"。
    - **已知局限（r2 Minor-R2-4）**：admin 拒绝审计无速率与数量上限，`Rejected` 审计永不清理，且每次拒绝都全量持久化 `authority.json`（r2 复审 P12 与本轮对其探针的复跑：1000 次已认证拒绝全部 `400`，`authority.json` 653 → 356,777 字节，约 +356 B/次，串行约 50–58 req/s，推进 4000 天并以最激进保留期清理后 1000 条 `Rejected` 仍在）。本 PR 不对已认证的运维动作限速或合并，依赖 admin token 的保管与运维侧审计。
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
| 用户与环境 | `user: evoremote`（`user` 须匹配 `name[:group]` / `uid[:gid]`，每段 1..=32 字节 `[A-Za-z0-9_.-]`；按**冒号前的账户名**拒绝 root / UID 0 的任何拼写：`root`、`ROOT`、`root:0`、`ROOT:wheel`、`root:x`、`0`、`00`、`0:0`，r2 Minor-R2-7）、`locale: C.UTF-8`、`path: /usr/local/bin:/usr/bin:/bin` |
| 目录约定 | 彼此独立的规范化绝对路径：`workspace: /work/workspace`、`state: /work/state`、`tmp: /work/tmp` |
| 容器隔离契约 | `non_root=true`、`read_only_root=true`、`no_new_privileges=true`、`docker_socket_mounted=false`、`host_home_mounted=false`、`host_pid_namespace=false`、`privileged=false` |
| 能力清单 | `native_resume=true`、`pause_quiesce=true`、`cancel_ack=true`、`exit_probe=true`、`max_concurrency=4` |
| **E4 spike 冻结能力实证（准入前置）** | `freeze_capability_evidence.status = pending_e4_spike`；**未提供 `verified` 实证（含引用路径、`sha256:` 摘要、`terminal_wait_and_kill_verified=true`、`process_tree_stop_verified=true`）时，`validate_for_admission` fail-closed 拒绝准入** |
| 网络出口 | `egress_profile_id: mars-prod-egress-v1`，白名单 `api.openai.com:443`、`api.anthropic.com:443`（主机须为 ASCII 主机名或规范 IPv4 点分字面量，r2 Minor-R2-7） |
| 秘密注入范围 | 引用 `docs/24-m2-security-gates.md`；强制 `refs_only=true`、`bundle_values_forbidden=true`；命名空间 `evoremote/provider/opencode`（字面路径，禁 glob 元字符，r2 Minor-R2-7） |
| 当前准入状态 | `blocked_pending_evidence` |

后续扩展 profile（如 `codex-v1`、`claude-code-v1`）按同一 schema 登记并同样受 E4 spike 冻结能力实证准入门禁约束。

### 2.2 校验器（Rust + Python 双端 fail-closed）
- Rust 模块：`crates/evoremote-controller/src/profile.rs`（`ProfileMatrix`、`ProfileEntry`、`UpgradeRollbackChecklist`、`validate`、`validate_for_admission`），复用 `production.rs` 导出的 `pub(crate)` ASCII/CJK 禁词集。
- 离线脚本：`deploy/profile-matrix-gate.py`（仅标准库，支持 `--matrix`、`--admit <id>`、`--upgrade`、`--self-test`）。
- 与 Rust 对齐（每条都有双端交叉样例与回归）：
  - digest / id 一律 `re.fullmatch`，模式不带 `$`（Python 的 `$` 也匹配尾换行之前，r2 复审时 `sha256:<64 hex>\n`、`opencode-v1\n` 在 Python 端放行；r2 Minor-R2-6）；
  - 严格 `int` 拒绝 `bool`/`float`；`max_concurrency` 上界 `u32::MAX`；`protocol_version` 为正整数且 ≤ `u64::MAX`（与 Rust `parse::<u64>` 同界：先去前导零再比较长度与数值，不对超长字面量调用 `int()`，因而不受 Python ≥ 3.11 的整数位宽限制影响；r2 Minor-R2-6）；
  - 目录 UTF-8 字节长度 ≤4096、禁止嵌套目录；`allowed_secret_namespaces` 非空且为不含 glob 元字符（`*` `?` `[` `]` `\`）的字面路径（`evoremote/*`、`**`、`*/*`、`evoremote/?` 均拒，r2 Minor-R2-7）；`object_pairs_hook` 拒绝任意深度的重复 JSON 键；
  - `user` 匹配 `name[:group]` / `uid[:gid]`（每段 1..=32 字节 `[A-Za-z0-9_.-]`，`root:`、`root :wheel`、`user@host`、含空白 / 控制字符 / 格式字符的写法直接 `invalid_user`），再按冒号前账户名拒绝 root / UID 0（r2 Minor-R2-7）；
  - `egress_whitelist` 为非空 `host:port` 列表：主机为 ASCII 主机名（RFC 1123 标签，每段 1..=63 字节，总长 ≤253）或**规范** IPv4 点分字面量（末段为纯数字时只接受四段、无前导零的点分写法），端口 1..=65535；拒绝 `user@host:443`、`host..:443`、`-host:443`、`api?.com:443` 以及 `127.1`、`0177.0.0.1`、`0x7f.0.0.1`、`2130706433` 这类会被 `inet_aton` 风格解析器折叠为回环的写法；不支持 IPv6（r2 Minor-R2-7）；
  - `doc_ref` 精确匹配 `docs/24-m2-security-gates.md`；`validate_for_admission` 同时要求 `admission_status == admitted`。
  - 失败输出结构化：`ValidationError`、`JSONDecodeError`、`UnicodeDecodeError`、`RecursionError`、`OSError` 与其他 `ValueError` 统一打印 `GATE FAILED: <code>: <detail>` 并以 exit 1 结束，**不输出 traceback**（r2 Minor-R2-6；此前 10 万层嵌套与非 UTF-8 文件会以 traceback 崩溃）。Rust 端对应失败码为 `malformed_profile_matrix`（嵌套超过 serde_json 递归上限 / 重复键）、`profile_matrix_read_failed` / `upgrade_rollback_read_failed`（非 UTF-8、缺文件）。
  - 交叉核对：r2 复审者的 305 例样例 + 本轮新增 60 例（user 语法、`u64` 边界、namespace / egress 变体、非 UTF-8、超长整数、深嵌套）共 365 例，双端 PASS/FAIL 全部一致、Python 端 0 traceback（r2 复审时为 298/305）。
- 自测结果：`profile-matrix-gate self-test: PASS (135 assertions)`（动态计数；含 9 个子进程用例断言 CLI 对敌意输入输出结构化错误且无 traceback）。
- **门禁性质披露**：条件化措辞检查为黑名单 lint（可被零宽空格/意译/繁体绕过），不是形式化语义保证；Python 门禁尚未接入 CI 自动执行（仓库无 `.github/workflows`）；Python 门禁对矩阵文件无体积上限，超深嵌套与超长数字字面量分别以 `RecursionError` / `ValueError` 结构化拒绝而非预先限量（r2 Minor-R2-12）。两端同时放行、未在本轮收紧的写法：`directories.*` 仅禁 `\0`（含换行等其他控制字符的路径仍通过）；`locale` / `path` / `base_os` 等字符串字段只有非空要求、无长度上限。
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
| 持久化失败告警（`alerts`） | 中 | 本租户 `/v1/alerts` / 运维 `/admin/v1/alerts` | 内存 + `failure-audit.jsonl` `0600` 有界轮转 | `alert_retention_ms`（默认 30d，范围 60s–365d），**仅清理已确认告警**（清理时原子重写 `failure-audit.jsonl`，重写后仍为 `0600`；`authority.json` 提交失败时把被裁剪告警追加回日志，见 §3.2"两文件窗口"）。系统级告警当前没有 ack 入口，`alert_retention_ms` 对其暂不生效（见 §3.2 已知局限） | **已接入** |
| 诊断日志 / provider 原始状态导出 | 高（可能含凭据） | 无法安全导出时**阻塞**，不复制整个 HOME | 单独受控通道 | 待 M3 后续接线 | 待接线 |

### 3.2 可执行清理接口与不变量
- 配置：`RetentionGovernanceConfig`（`idempotency_retention_ms`、`audit_retention_ms`、`event_retention_ms`、`alert_retention_ms`、`dry_run`），非法值 fail-closed 返回 400。
- 入口：`Authority::run_retention_cleanup` 与运维路由 `POST /admin/v1/retention/cleanup`。请求体 `tenant_id` 可省略；显式 `"tenant_id": null` 与省略等价，均为全局作用域（r2 Minor-R2-12）。
- 保证：
  - **persist-first & fail-closed**：有待删除告警时，先做与 `persist_state` 相同的 owner 锁校验（`owner.lock` 已被带外替换 → `503`、锁存 `blocked`、日志**不重写**，r2 Minor-R2-1），再原子重写 `failure-audit.jsonl`（失败返回 503 且不改内存、不提交审计）；然后提交权威状态 `authority.json`，成功后才裁剪内存告警；无任何删除时跳过 `commit_state`，避免空跑触发磁盘故障 503；`blocked == true` 时拒绝执行（含 `dry_run`）。
  - **两文件窗口（r2 Minor-R2-1）**：`failure-audit.jsonl` 重写成功后 `authority.json` 提交失败 → 503、`blocked` 锁存、内存告警不变。此时被裁剪的告警已从磁盘消失，于是把这几条告警（含其确认状态）**追加回** `failure-audit.jsonl`（best-effort 回滚）：重启后告警仍在，随后成功的清理照常计入 `removed.alerts` 并落 `retention_cleanup` 审计。回滚通过追加实现，告警移到文件末尾（只影响超过 256 条内存上限时的截断顺序）；回滚自身失败（同一磁盘故障）时 503 消息会写明"restoring N pruned alert(s) … also failed"，此时告警仍可能从磁盘消失且没有 `retention_cleanup` 审计，内存状态与该 503 是仅有的痕迹。
  - **幂等**：相同时间戳重复执行（含重启后）返回 0 删除量。
  - **严格租户作用域与计数完整**：`tenant_id` 作用域同时约束 `idempotency`、`approval_domain.idempotency`、`events`、`audits`、`alerts`；`by_tenant[t]` 含 `idempotency`/`approval_idempotency`/`events`/`audits`/`alerts` 五项；系统级告警（`tenant_id: null`）不在任何租户作用域内，只有全局清理会删除它们，并单独计入 `removed.system_alerts`（`removed.alerts = sum(by_tenant[*].alerts) + removed.system_alerts`）。
  - **保护权威安全记录**：绝不删除 `AuditOutcome::Rejected`、`policy_ceiling_register`、`retention_cleanup`、`approval_idempotency_cleanup`、`source_release`、`commit`、`abort`、`unfreeze_source`、活跃任务事件/审计、未确认告警。
- **已知局限**：
  - `commit_state` 按 `candidate.audits.last()` 推断单次提交的告警归属租户；若单次提交同时新增多租户审计，仅归属到最后一个租户。
  - 系统级告警没有 ack 与清理路径（r2 Minor-R2-2）：`acknowledge_alert` 只匹配 `tenant_id == device.tenant_id` 的告警，也没有运维 ack 路由，因此 `removed.system_alerts` 在当前外部行为下恒为 0；`owner_lock_replaced`、启动期持久化失败、运维拒绝审计持久化失败等系统级告警只能在 256 条内存上限处被淘汰。清理逻辑中该分支的正确性（租户作用域不删、全局清理计数）由带外种子文件构造的已确认系统级告警回归覆盖。系统级告警的删除不产生任何租户的 `retention_cleanup` 审计（审计记录以租户为键）。
  - 重写会丢弃内存上限之外的磁盘告警并低估计数（r2 Minor-R2-8）：`load_failure_alerts` 只保留最新 256 条，重写只写回内存中的告警。`max_entries=4096` 时若磁盘有 300 条，清理 1 条后文件由 301 行变为 255 行，更早的磁盘告警与 Ack 行被静默丢弃，而 `removed.alerts` 只计 1。
  - owner 锁被替换之后的回滚追加与既有的告警追加一样，是在不持锁的情况下写入 `failure-audit.jsonl`（AGENTS.md 的"至多一个持锁者可写"只约束权威状态文件）。

---

## 4. 测试与变异验证

### 4.1 新增测试（`crates/evoremote-controller/tests/m3_b1_governance.rs` + `execution.rs` 单测）
- `alerts_are_strictly_isolated_per_tenant_and_no_existence_oracle`（含 8 线程 × 20 轮并发跨租户读隔离）
- `failure_audit_config_enforces_bounds_and_rotates_atomically`
- `policy_ceiling_strict_reject_denies_numeric_cap_relaxation_by_default`
- `admin_ceiling_routes_require_operator_auth_audit_and_persist_across_restart`
- `profile_matrix_and_upgrade_rollback_validation_fail_closed`
- `retention_cleanup_is_idempotent_per_tenant_preserves_security_records_and_validates_config`
- `alert_retention_cleanup_is_persistent_across_restart_and_fail_closed_on_rewrite_error`（r1：Major-C-1 / M12 / M13 / Minor-C-3；r2 追加：提交失败后回滚被裁剪告警并跨重启存活、重写后文件 `0600`（N2）、恰一条 `retention_cleanup` 审计）
- `failure_audit_append_recovers_from_truncated_tail_and_tightens_0600`（r1：Minor-A2-1 / Minor-A2-3）
- `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503`（r1：Major-A4-1 / M10 / M15 / M16 / M21 / 统一 401 / `ADMIN_ROUTES`；r2 追加：`ceiling_id` 空串与 129 字节、128 字节正边界（M15b）、全部 admin 路由 × {无头、畸形头、错误令牌、设备令牌、配对令牌、未配置 admin} 文案唯一（Minor-R2-10）、结构性拒绝逐类"400 且审计数不变"（Minor-R2-5 / Minor-R2-9）、`blocked` 下 HTTP 层拒绝 `503 service_blocked`、审计持久化失败 `503 persistence_failed` 且告警归属 `system`（Minor-R2-3））
- `intersect_ceilings_rejects_numeric_relaxation_even_under_intersect_min`（r1：Major-A3-1 / M8）
- `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope`（r1：Major-C-3 / M6a / M6b / M14 / M20 / M22）
- `profile_matrix_cross_check_strict_rules_and_admission_status`（r1：Minor-B / Minor-B-1；r2 追加 Rust 侧：尾换行 digest/id、`protocol_version` 的 `u64` 边界、`user` 语法与冒号前账户名判 root、namespace glob 变体、egress 主机语法、深嵌套 / 重复键 / 非 UTF-8 / 缺文件的结构化失败码）
- `system_level_alerts_survive_tenant_scoped_cleanup_and_are_counted_globally`（r2：Minor-R2-11 N4 / N5，带外种子文件构造已确认系统级告警；Minor-R2-2 的无 ack 路径亦有断言）
- `retention_cleanup_refuses_to_rewrite_failure_audit_once_the_owner_lock_is_replaced`（r2：Minor-R2-1 重写前的 owner 锁校验）
- `execution::r1_retention_tests::retention_cleanup_scopes_approval_idempotency_protects_unfreeze_and_active_events`（r1：Major-C-2 / Minor-C-1 / M18；r2 Major-R2-1：夹具增加指向 `Aborted` 迁移的过期记录，使 `tenant_scope` 守卫成为被测对象）
- `execution::r1_retention_tests::r2_tenant_scope_guard_is_the_only_protection_for_quiescent_tenant`（r2 Major-R2-1：采纳复审者探针，静默租户下守卫是唯一保护）

### 4.2 全量测试结果
- 命令：`cargo test --workspace --no-fail-fast`
- 结果：**241 passed; 0 failed; 1 ignored**（r1 修复后 `238 passed; 0 failed; 1 ignored`；r2 修复新增 **3** 个测试：2 集成 + 1 lib 单测，既有测试仅追加断言、未删除未弱化）
- `deploy/profile-matrix-gate.py --self-test`：`PASS (135 assertions)`（r1 修复后为 25）
- 关键新测试（`m3_b1_governance` 14 个 + `r1_retention_tests` 2 个）以 `--test-threads=4` 重复 20 轮无失败。
- 复审者探针复跑（r2 复审的 15 个探针原样放入 `/tmp` 副本执行，未入库）：13 个通过；`probe_p3`（两文件窗口）与 `probe_p11`（`blocked` 下拒绝被吞）各在断言**旧缺陷行为**处失败——P3 现为 503 后 `pruned-alert-still-on-disk=true`、重启后 `total=1`、再次清理 `alerts=1`；P11 现为 `503 service_blocked`。P7b 故障注入后 `retention_cleanup … alerts=2` 审计已持久化（复审时为 0 条且 2 条告警从磁盘消失）；P14 的 `policy` 内重复键现为 `400 duplicate object key`；P15 无头部请求 `distinguishable=false`。

### 4.3 变异验证（`/tmp` 副本 `git archive HEAD` 执行，独立 `CARGO_TARGET_DIR`；每个变异后还原并校验 SHA-256 与 pristine 一致，终态 `diff -rq pristine mut-src` 为空）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| M1–M5 | 原 PR 变异（租户隔离、轮转、StrictReject、admission、幂等清理） | `m3_b1_governance.rs` | **全部 RED** |
| M6a | 去掉 `Rejected` 审计保护 | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| M6b | 仅保留活跃任务保护 | 同上 | **RED (killed)** |
| M8 | `intersect_ceilings` 改为 `IntersectMin` | `intersect_ceilings_rejects_numeric_relaxation_even_under_intersect_min` | **RED (killed)** |
| M10 | `run_retention_cleanup` 跳过 `check_blocked` | `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503` | **RED (killed)** |
| M12 | 先裁剪内存告警再持久化 `authority.json`（适配 r2 代码：提交失败不恢复内存） | `alert_retention_cleanup_is_persistent_across_restart_and_fail_closed_on_rewrite_error` | **RED (killed)** |
| M12b | 告警清理跳过重写 `failure-audit.jsonl` | 同上 | **RED (killed)** |
| M13 | 告警清理忽略 `acknowledged` | 同上 | **RED (killed)** |
| M14 | 去掉 `audit_retention_ms` 上界 | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| M15 | `validate_admin_ceiling_id` 恒 `Ok(())` | `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503` | **RED (killed)** |
| **M15b** | `validate_admin_ceiling_id` 仅去掉空串 / `>128` 判断（r2 复审存活） | 同上（r2 增加 `ceiling_id` 空串 / 129 字节用例） | **RED (killed)**：空串注册返回 200 |
| M16 | `note` 长度校验恒通过 | 同上 | **RED (killed)** |
| M18 | 事件清理忽略活跃任务 | `r1_retention_tests` | **RED (killed)** |
| M20 | 审计清理忽略 `tenant_scope` | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| M21 | `register_policy_ceiling` 顶部移除 `check_blocked` | 同上 | 等价变异（所有提交/拒绝审计路径均经 `commit_state` 返回 503；r2 代码未改变该结论） |
| M22 | `dry_run` 落入真实执行 | `retention_cleanup_protects_terminal_rejected_and_named_ops_and_enforces_tenant_scope` | **RED (killed)** |
| **N1** | `cleanup_approval_idempotency` 删除 `tenant_scope` 守卫（r2 复审存活 → Major-R2-1） | `r1_retention_tests` 两个单测 | **RED (killed)**：修正夹具后 B 作用域清理释放了租户 A 的记录（`exactly tenant-b's record`），静默租户探针同样失败 |
| **N2** | `rewrite_failure_audit_alerts` 临时文件 `0o644`（r2 复审存活） | `alert_retention_cleanup_is_persistent…`（r2 断言重写后 `0600`） | **RED (killed)** |
| N3 | `audit_policy_ceiling_rejection` no-op（适配 r2 代码） | `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503` | **RED (killed)** |
| **N4** | 租户作用域也清理系统级告警（r2 复审存活） | `system_level_alerts_survive_tenant_scoped_cleanup_and_are_counted_globally` | **RED (killed)** |
| **N5** | `system_removed_alerts` 恒 0（r2 复审存活） | 同上 | **RED (killed)** |
| N6 | 去掉追加前补 `\n` | `failure_audit_append_recovers…` | **RED (killed)** |
| N7 | 去掉追加时收紧 0600 | 同上 | **RED (killed)** |
| N8 | 空跑仍 `commit_state` | `alert_retention_cleanup_is_persistent…` | **RED (killed)** |
| N9 | `unfreeze_source` 名回退为 `source_unfreeze` | `r1_retention_tests` | **RED (killed)** |
| N10–N16 | 去掉 `admission_status` / root 判定 / `protocol_version` / 嵌套目录 / egress 条目 / `doc_ref` / namespace 检查（N16 适配 r2 代码） | `profile_matrix_cross_check_strict_rules_and_admission_status` | **全部 RED (killed)** |
| N17 | 共享禁词集内 `"条件"` 改为 `"条件XX"` | `profile_matrix_and_upgrade_rollback…` | GREEN — 冗余词条弱变异（`"允许时"` 仍命中），等价类，不计 |
| P18/P19/P23/P24 | Python 跳过 admission / conditional / container / digest（P24 适配 r2 代码） | `profile-matrix-gate.py --self-test` | **全部 RED (killed)** |
| P25–P35 | Python：root 判定 / `_strict_int` / 重复键 / 嵌套目录 / `admission_status` / u32 上界 / 字节长度 / namespace / egress / `doc_ref` / `protocol_version` 回退（P25、P32、P33 适配 r2 代码） | `profile-matrix-gate.py --self-test` | **全部 RED (killed)**（15/15） |
| R2-1a | 去掉提交失败后对被裁剪告警的回滚 | `alert_retention_cleanup_is_persistent…` | **RED (killed)**：`pruned alert must be restored to failure-audit.jsonl after a failed commit` |
| R2-1b | 去掉重写前的 owner 锁校验 | `retention_cleanup_refuses_to_rewrite_failure_audit_once_the_owner_lock_is_replaced` | **RED (killed)**：`failure-audit.jsonl must stay append-only once the owner lock is replaced` |
| R2-3a | HTTP 层拒绝审计的持久化失败重新被 `let _ =` 吞掉 | `admin_ceiling_http_rejections_are_audited_and_blocked_returns_503` | **RED (killed)**：`blocked` 下拒绝返回 400 |
| R2-3b | 拒绝审计失败告警重新归属 body 租户（`commit_state`） | 同上 | **RED (killed)**：`operator-caused persist failure is not a tenant alert` |
| R2-5 | `parse_admin_json` 回退为 `serde_json::from_slice`（last-wins） | 同上 | **RED (killed)**：嵌套重复键不再 400 |
| R2-10 | 无 `Authorization` 头改回 `missing bearer credential` | 同上 | **RED (killed)**：401 文案出现两种 |
| R2-6r（Rust） | `is_valid_protocol_version` 去掉 `u64` 上界 | `profile_matrix_cross_check_strict_rules_and_admission_status` | **RED (killed)** |
| R2-7a–d（Rust） | root 判定回退为整串比较 / 去掉 `user` 语法 / namespace 回退为仅拒精确 `*` / egress 去掉主机语法 | 同上 | **全部 RED (killed)**（去掉 `user` 语法后 ` root:wheel` 被直接接受，`unwrap_err` 落在 `Ok` 上） |
| Q-R2-6a–c（Python） | digest/id 恢复 `^…$` + `match` / 去掉 `protocol_version` 上界 / 异常捕获回退为旧集合 | `profile-matrix-gate.py --self-test` | **全部 RED (killed)**（`Q-R2-6c`：深嵌套重新输出 traceback） |
| Q-R2-7a–d（Python） | root 判定整串比较 / 去掉 `user` 语法 / namespace 仅拒精确 `*` / egress 回退旧逻辑 | `profile-matrix-gate.py --self-test` | **全部 RED (killed)**（`Q-R2-7a`：`root:root` 放行；`Q-R2-7b`：` root:wheel` 放行） |

合计 70 个变异：**68 RED**，2 个 GREEN 均为已判定的等价变异（M21、N17）。每个 RED 都核对为目标测试的断言失败（而非编译错误或脚本参数错误）。

---

## 5. 诚实未验证边界
- 所有验证均在 **本机 macOS**（arm64，cargo 1.100.0，Python 3.9.6）完成；真实 Linux `ENOSPC`、磁盘满盘下的双写/轮转/回滚、真实 `RLIMIT`、文件 mode 在非 macOS 平台上的表现、多租户实机隔离与 Mars 真机验证均待 Mars 上电后复验。
- **两文件窗口（Minor-R2-1）的验证方式**：用"把 `authority.json` 换成目录"注入提交失败，未在真实满盘环境复现；"重写成功 → 提交失败 → 回滚追加也失败"这条残余路径只有代码与 503 消息，没有回归注入（需要同一磁盘故障同时满足三个条件），其后果是告警可能从磁盘消失且无 `retention_cleanup` 审计。owner 锁替换用"带外删除并重建 `owner.lock`"模拟，未覆盖真实第二实例的并发启动竞争（docs/08 场景）。
- **系统级告警没有 ack 与清理入口（Minor-R2-2）**：本轮只披露并用带外种子文件覆盖清理分支，没有新增运维 ack 路由；`removed.system_alerts` 在当前外部行为下恒为 0。
- **admin 拒绝审计无上限（Minor-R2-4）**：本轮只披露，未实现限速、合并或保留策略。
- **双端一致性（Minor-R2-6 / Minor-R2-7）**：以 365 例交叉样例与两端的自测/回归为据，不是形式化等价证明；本轮收紧后 `user`、egress 主机、namespace 均为 ASCII 规则，不再依赖 Unicode 字符类别。两端一致放行、未收紧的写法见 §2.2（目录除 `\0` 外的控制字符、`locale`/`path` 等字段无长度上限、Python 门禁无体积上限）。条件化措辞 lint 的绕过面未变（§2.2 披露）。
- **未修复的既有行为**：>1 MiB body 在返回 413 后不排空，客户端可能先遇到 EPIPE（M2 既有 `read_request`，非本 PR 引入）；`GET /admin/v1/policy-ceilings` 不校验持久化的 `policy_digest`（§1.4）；`"tenant_id": null` 等价全局作用域（§3.2）。
- `opencode-v1` 真实容器镜像构建、签名、SBOM、漏洞门与强隔离（gVisor/Kata）尚未实测；当前 `deploy/profile-matrix.json` 为结构与门禁校验基线，准入状态保持 `blocked_pending_evidence`；egress 主机规则对真实代理 / 防火墙的解析行为未做端到端验证。
- 诊断日志独立保留管线、静态加密密钥轮换/KMS 集成与安全导出扫描器尚未接线。
- 本 PR 不涉及 EvoBuddy `eb-kernel` 的 create_run/create_task/dispatch/legacy-grant 对应路径，未做对照。
- **本文档不宣称 M2 gate 已闭合**。
