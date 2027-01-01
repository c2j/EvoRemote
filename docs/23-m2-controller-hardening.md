# EvoRemote M2 Controller 硬化记录（第五梯队 线 2）

- 日期：2026-12-31
- 分支：`c2j/m2-controller`（基线 `origin/main` `cd6a571`）
- 对应缺口：[docs/21-m2-unattended-hardening.md](21-m2-unattended-hardening.md) §1/§1.1/§1.3、[docs/17-m1-approval-semantics.md](17-m1-approval-semantics.md) §3.3/§4.6/§8 A2/B5
- 严格边界：仅修改 `crates/evoremote-controller/`、`crates/evoremote-protocol/src/e2.rs`、`docs/02-protocol.md`、本文件；未修改 runner、`deploy/`、`docs/21*` 或 EvoBuddy 仓库。

## 1. 提交序列

| Commit | 内容 |
|---|---|
| `4b5c232` | 修复 Issue #16：`session_portability` 测试临时目录互斥与竞态安全（保留） |
| `77cbed8` | 引入服务器侧策略 Ceiling 模型（`approval.rs`/`execution.rs`）与批量审批/告警 ack wire 载荷（`evoremote-protocol/src/e2.rs`） |
| `5589d1d` | 接线 `ApprovalDomain::cleanup_idempotency` / `release_idempotency` 30 天保留清理到 `execution.rs` |
| `acc85bf` | 新增 pending 审批队列查询（`GET /v1/tasks/{id}/approvals`）与次日批量作答路由（`POST /v1/tasks/{id}/approvals/batch-answer`） |
| `e84cebf` | 新增持久化失败次日可见告警队列（`GET /v1/alerts`、`POST /v1/alerts/{id}/ack`）与独立 out-of-band `failure-audit.jsonl` |
| `1f526c8` | 新增独立集成测试 `crates/evoremote-controller/tests/m2_controller_hardening.rs`（5 个用例） |

## 2. 新增 API 与语义

### 2.1 pending 审批队列查询与次日批量作答（docs/21 §1.1）
- `GET /v1/tasks/{id}/approvals`（支持 `?attempt_id=`）：只读返回未关闭 pending 审批列表（跨租户返回 `404 task_not_found`，无存在性 oracle）。
- `POST /v1/tasks/{id}/approvals/batch-answer`（`BatchAnswerApprovalsBody`，单批上限 `MAX_BATCH_APPROVAL_ANSWERS = 64`）：
  - 超限批量在评估任何条目之前拒绝 `400 batch_too_large` 并落审计。
  - 每条作答独立通过 `Authority::answer_approval_with_key` 执行 epoch/attempt/grant_version/状态门校验与逐条幂等提交。
  - 部分失败逐项显式回报（`ok: false` + `status`/`code`/`message`/`details`），不静默吞错也不回滚已提交的成功项。
  - 若中途遇到 `service_blocked` / `persistence_failed`，立即 fail-closed 中止批次并返回错误。

### 2.2 上级/组织策略 Ceiling 交集（docs/17 A2）
- 模型：`PolicyCeiling`、`CeilingScope::{Tenant, Task(TaskId)}`、`FoldedCeiling`、`CeilingApplication`、`MAX_POLICY_CEILINGS = 64`（`approval.rs`）。
- 仅运维/服务器侧注册：`Authority::register_policy_ceiling`（包声明无法修改 ceiling）；注册时校验与租户 ceiling 的一致性，违规拒绝 `policy_ceiling_conflict` 并落审计。
- 包 `validate` 与 `tighten_grant_policy` 均强制交集：
  - 包声明显式放宽上级 denied/收紧项 → fail-closed 拒绝 `policy_ceiling_violation` 并落审计；
  - 合法收紧通过；
  - 包内沉默项继承上级 ceiling，形成 `effective_policy` / `effective_policy_digest` / `ceiling_sources` 并注明 `tightened_by`。
- `issue_grant` 读取 `policy.effective()`（而非声明的 `policy.policy`），确保被 ceiling 收紧的 TTL 与工具范围实际生效。

### 2.3 审批幂等域 30 天清理接线（docs/17 B5）
- 在 `Authority::cleanup_idempotency`（以及 `sweep_lease_timeouts`）调用 `cleanup_approval_idempotency`，通过 `ApprovalDomain::release_idempotency` 按以下条件同时满足时才释放：
  1. 距创建已满 `POLICY_DIGEST_RETENTION_MS`（30 天）；
  2. 目标迁移为终态（`Aborted` 或被更高 epoch 的 `Committed/Resumed` 迁移取代），且无未关闭 pending 审批、无存活（`Issued`/`Active`）租约；
  3. 历史无 `migration_id` 记录保守回退为仅在整租户静默时释放。
- 释放数量按租户记录 `approval_idempotency_cleanup` 审计事件。

### 2.4 持久化失败告警队列与独立失败审计通道（docs/21 §1.3）
- `Authority::commit_state` 持久化失败或 owner 锁被替换时，保持 persist-first 与 `blocked = true` 锁存语义，同时：
  1. 在内存告警队列 `alerts`（上限 256）写入 `PersistenceFailureAlert`；
  2. best-effort 以 `0600` 追加 `sync_all` 到独立于权威状态文件的 `failure-audit.jsonl`（重启后 `open_with_clock` 回读恢复）。
- 新增 `GET /v1/alerts`（`blocked=true` 时仍可读）与 `POST /v1/alerts/{id}/ack`（幂等确认，不清除 `blocked`）。

## 3. 测试与验证结果

### 3.1 全量测试
- 命令：`cargo test --workspace --no-fail-fast`
- 结果：**225 passed; 0 failed; 1 ignored**（较 `origin/main` 基线 `202/0/1` 增加 **23** 个通过测试）。

### 3.2 新增测试（`crates/evoremote-controller/tests/m2_controller_hardening.rs` + `approval.rs` 单测）
- 集成测试（5 个）：
  - `pending_approval_queue_query_filters_by_attempt_and_isolates_tenants`
  - `batch_answer_approvals_validates_per_item_reports_partial_failures_and_replays`
  - `server_policy_ceiling_rejects_relaxation_allows_tightening_and_enforces_effective_grant`
  - `approval_idempotency_cleanup_respects_retention_and_terminal_state`
  - `persistence_failure_populates_alert_queue_and_out_of_band_audit_log`
- 单元/修复测试：
  - `approval::tests::policy_ceiling_rejects_explicit_relaxation_and_intersects_silence`
  - `approval::tests::policy_ceiling_folds_tenant_and_task_scopes_and_rejects_inconsistent_config`
  - `approval::tests::scoped_idempotency_release_removes_only_releasable_records_and_reports_them`

### 3.3 Issue #16 连跑证据
- 命令：`for i in $(seq 1 25); do cargo test -p evoremote-controller --lib session_portability --quiet; done`
- 结果：**25/25 通过**（无 temp-dir 碰撞）。

### 3.4 变异验证（`/tmp` 副本执行，完毕已清理，工作树零残留）

| 变异 | 注入缺陷 | 目标回归 | 结果 |
|---|---|---|---|
| M1 | `validate` 跳过 `apply_policy_ceiling` 校验（强制返回 `None`） | `server_policy_ceiling_rejects_relaxation_allows_tightening_and_enforces_effective_grant` | **RED (`rc=101`)** |
| M2 | `issue_grant` TTL 读取 `policy.policy` 而非 `policy.effective()` | `server_policy_ceiling_rejects_relaxation_allows_tightening_and_enforces_effective_grant` | **RED (`rc=101`)** |
| M3 | `cleanup_idempotency` 移除 `self.cleanup_approval_idempotency(candidate, now)` | `approval_idempotency_cleanup_respects_retention_and_terminal_state` | **RED (`rc=101`)** |
| M4 | `commit_state` 移除 `self.record_persistence_failure(...)` | `persistence_failure_populates_alert_queue_and_out_of_band_audit_log` | **RED (`rc=101`)** |

## 4. 诚实未验证边界
- 所有验证均在 **本机 macOS** 完成；**真实 Linux `ENOSPC`（磁盘满盘）** 下 `persist_state` 与 `failure-audit.jsonl` 双写失败的行为尚未实测，**待 Mars 复验**。
- 当权威状态目录本身完全不可写（满盘/只读）时，`failure-audit.jsonl` 的落盘可能同样失败；此时仅保证内存 `alerts` 与 `blocked=true` 可见（不假装已落盘）。
- 未触碰 Runner 端 `toolhost.rs`（docs/21 C1/G5 仍未接线）、容器隔离/网络出口/镜像签名 SBOM（docs/21 §1.4 gate ①–④ 仍待后续梯队）。
