# M3-A 生产化扩展（第一梯队）

本文记录 docs/14 rev 3.2「M3 — 生产化扩展」第一梯队的三项落地，以及与 docs/02 路由表的对应关系。审批相关归无人值守线，回迁冲突硬化归 E7-hardening，本档不实现。

## 范围

| 项 | 行为 | 代码 |
|---|---|---|
| 多租户多任务配额准入 | 每租户活跃迁移数、活跃任务数上限可配；超限返回 429 `quota_exceeded`，拒绝落审计，细节含租户、方法、时间 | `production::check_quota`；`Authority::create_migration` / `reverse_migration` |
| 只读观测/告警 | `GET /v1/observability` 按已认证设备令牌的租户返回计数、配额使用、记录存储字节、blocked / 待复核告警；不返回跨租户聚合 | `Authority::observability`；`daemon.rs` 路由 |
| 部署清单 | `deploy/production-checklist.json` schema 校验 fail-closed：loopback 或私有隧道暴露、三种重启编排写死、数据目录与保留期、告警阈值 | `ProductionChecklist::validate` |

不改 eb-kernel wire schema。E2 执行权事务、E3 Runner、E6-min 反向交接语义保持：幂等重放先于配额检查，已准入请求在饱和后仍返回已存响应；拒绝不写幂等记录。

## 配额

默认上限（可被清单或 `DaemonConfig::with_production_policy` 覆盖）：

- `max_active_migrations_per_tenant` = 64（合法范围 `1..=100_000`）
- `max_active_tasks_per_tenant` = 64（同上）

活跃计数只含非终态迁移。活跃任务数按该租户非终态迁移上的不重复 `task_id` 计。计数在克隆候选上、在 persist 之前完成；超限走 `reject_audited`，不提交状态。

429 体：

```json
{
  "code": "quota_exceeded",
  "status": 429,
  "message": "tenant active migration quota exceeded (4/4)",
  "service_blocked": false,
  "details": {
    "scope": "active_migrations",
    "used": 4,
    "limit": 4,
    "operation": "create_migration",
    "tenant_id": "tenant-a",
    "occurred_at_unix_ms": 1700000000000
  }
}
```

`scope` 为 `active_migrations` 或 `active_tasks`。`operation` 为 `create_migration` 或 `reverse_migration`。审计事件的 `outcome` 为 `rejected:quota_exceeded`，并带同一租户、操作与时间戳。

反向交接同样计入配额：源迁移仍处于非终态 `Resumed`，新建的反向迁移是第二条非终态记录。

## 观测

`GET /v1/observability` 需要设备令牌（与 `GET /v1/audit` 相同的 401 路径）。响应 `schema_version` = 1，字段：

- `tenant_id`、`generated_at_unix_ms`、`service.incarnation`、`service.service_blocked`
- `counters`：该租户的迁移总数、活跃迁移/任务/执行、按 phase 计数、未完成上传、未消费且未过期的 ready 凭据、待审批、未知效果复核、活跃 fence、冻结 runner、待取消、分发/事件/审计/幂等记录数、`tenant_storage_bytes`
- `quotas.active_migrations` / `active_tasks`：`used`、`limit`、`remaining`、`warn_percent`
- `quotas.storage_bytes`：`used`、`warn_bytes`、`critical_bytes`
- `alerts`：仅本租户

`tenant_storage_bytes` 是该租户权威记录的 JSON 序列化长度之和，不是磁盘配额，也不含其他租户的字节。告警只读，本接口不改变状态。

| 条件 | code | severity |
|---|---|---|
| 服务因持久化失败闩锁 | `service_blocked` | critical |
| 活跃迁移或任务 `used >= limit` | `quota_critical_<scope>` | critical |
| `used * 100 >= limit * warn_percent` 且未饱和 | `quota_warning_<scope>` | warning |
| 存储 `>= critical` | `storage_critical` | critical |
| 存储 `>= warn` 且未达 critical | `storage_warning` | warning |
| `unknown_effect_reviews > 0` | `unknown_effect_reviews_pending` | warning |
| `pending_approvals > 0` | `approvals_pending` | info |
| `frozen_runners > 0` | `runners_frozen` | warning |

## 部署清单

`deploy/production-checklist.json` 的 `schema_version` 必须为 1。`serde(deny_unknown_fields)` 拒绝多余字段与缺字段。校验失败时 `DaemonConfig::from_production_checklist` 不产生可启动配置。

| 字段 | fail-closed 规则 |
|---|---|
| `exposure` | 仅 `loopback` 或 `private_tunnel` |
| `bind` | 合法 `IP:PORT`。`loopback` 必须是环回地址且 `tunnel` 为 null。`private_tunnel` 不得是 `0.0.0.0` / `::`，且必须声明非空 `tunnel`（≤256 字节） |
| `data_dir` | 绝对路径、已规范化（无 `.` / `..`）、非 `/`、无 NUL、长度 ≤4096。状态文件为 `<data_dir>/authority.json` |
| `limits` | 两个上限均为 `1..=100_000` |
| `observability` | `quota_warn_percent` 为 `1..=99`；`storage_warn_bytes > 0`；`storage_critical_bytes > storage_warn_bytes` |
| `retention.idempotency_retention_ms` | `60_000..=365 天`（毫秒）。打开 Authority 时写入保留期 |
| `restart_orchestration` | `daemon_kill9`、`runner_process_restart`、`server_restart.orchestration` 均为 1..=2048 字节的固定过程，不得含 `conditional`、`if available`、`条件允许`。`server_restart.method` 仅 `container_kill9_recreate` 或 `vm_snapshot_restore` |

环回绑定保持 `allow_non_loopback = false`。私有隧道且绑定非环回地址时才置 `allow_non_loopback`。仓库内规范清单是环回绑定，不声明隧道。

## 验收

集成测试在 `crates/evoremote-controller/tests/m3_production.rs`：

- 16 线程同时创建，上限恰好放行、其余 429，每次尝试都有审计，重放先于配额，重启后计数与拒绝审计仍在。
- 任务配额独立于迁移配额。
- 租户 A 的观测响应在租户 B 写满并被拒绝后字节级不变；A 的响应不含 B 的标识，反之亦然。未携带或错误令牌为 401。
- 规范清单通过校验；不完整、公网、未指定地址、相对/`..` 数据目录、条件化重启、未知重启方法均拒绝，且 `DaemonConfig` 推导同样失败。由清单启动的守护进程使用清单中的限额与告警阈值，状态写入声明的数据目录。

变异（临时副本，不改产品树）：`m3_mutation_probes_turn_red_on_scratch_copies` 把产品源复制到临时目录后做三处单点改动，再以独立 crate 跑锚点测试，要求非零退出。

| 探针 | 植入 | 锚点必须变红 |
|---|---|---|
| 配额放行 | `check_quota` 开头直接 `Ok(())` | `quota_admission_is_audited_and_atomic_under_16_thread_concurrency` |
| 跨租户计数 | `tenant_counters` 去掉租户过滤 | `observability_requires_auth_and_does_not_leak_across_tenants` |
| 清单放行 | `validate` 在 schema 检查前返回成功 | `deployment_checklist_is_fixed_restart_fail_closed` |

对应单元测试在 `production.rs` 内覆盖清单拒绝码与告警阈值组合。
