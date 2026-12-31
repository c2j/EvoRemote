# EvoBuddy 与 EvoRemote 协议设计

- 日期：2026-12-18。
- 状态：拟议 API v1；下列字段、路由和错误语义尚未实现，不代表已有服务。
- 前提与交接状态：[架构与交接设计](01-architecture-and-handoff.md)。
- Rust 组件边界：[共享 crate 与实施审计](03-shared-crates-and-audit.md)。

## 1. 协议分层

| 通信边界 | 建议方案 | 职责 |
|---|---|---|
| EvoBuddy → Controller | HTTPS + JSON | 预检、创建迁移、提交、取消、任务操作与审批 |
| Controller → EvoBuddy | SSE，支持持久游标重放 | 迁移进度、执行内容、审批与运行状态 |
| 状态包/文件 | HTTPS 分块上传下载 | 断点续传、哈希校验、大小限制 |
| Controller ↔ Remote Runner | 独立、版本化且经过认证的内部控制协议 | 启动、停止、epoch 校验、心跳、状态与事件 |
| Runner ↔ Agent | ACP 或 provider 原生协议 | 真正的 Agent 会话和工具请求 |
| 桌面 ↔ 独立本地 Runner | Unix socket / Windows named pipe | 本机执行、停止与导出 |

Controller ↔ Runner 的传输尚未选定；不必为了外部 API 采用 HTTPS/JSON，就让 Agent 也使用同一协议。交互终端未来可采用 WebSocket，但不是迁移 v1 的必要依赖。

ACP 不是 EvoBuddy ↔ EvoRemote 的整体控制协议：它不负责容器调度、状态包、跨主机执行权和迁移事务。

## 2. 版本和身份

独立管理三个版本：

1. API/wire 协议版本。
2. handoff package schema 版本。
3. provider 检查点和适配器版本。

Rust crate 版本另行管理。共同使用 Rust 类型并不能替代 wire 兼容性检查；协议兼容也不能证明原生检查点兼容。

### 2.1 控制请求公共字段

| 字段 | 语义 |
|---|---|
| `protocol_version` | 请求的协议版本 |
| `request_id` | 单次请求的追踪身份，不作为重试去重键 |
| `task_id` / `execution_id` | 稳定任务与执行链 |
| `migration_id` | 适用时绑定一次迁移 |
| `idempotency_key` | 一个逻辑变更操作的去重键 |
| `execution_epoch` | 任务执行权代际；适用于受执行权约束的操作 |
| `expected_state_version` | 状态变更的 CAS 前提 |

字段按操作需要出现，创建操作由服务分配的身份不要求客户端预先知道。scope 必须绑定经过认证的用户/租户，不能只依赖调用者提供的 task ID。

同一 scope 内，同一 idempotency key 与相同请求内容返回同一逻辑结果；相同 key、不同内容返回冲突。去重记录必须与实际变更原子保存，不能只放内存缓存。保留期和过期后的处理规则需在实现前确定。

## 3. 建议外部路由

以下都是接口提案，不是可直接调用的部署地址。

| 方法与路径 | 用途 |
|---|---|
| `GET /v1/capabilities` | 协议、包格式、Agent/profile/镜像能力 |
| `GET /v1/observability` | 只读租户观测/配额/告警快照（M3-A 已实现，见 docs/20） |
| `POST /v1/migrations` | 创建迁移事务、源端登记与目标准备 |
| `GET /v1/migrations/{id}` | 查询权威阶段、owner、版本、凭据和阻塞原因 |
| `POST /v1/migrations/{id}/uploads` | 创建绑定 manifest 的上传会话 |
| `PUT /v1/migrations/{id}/uploads/{upload}/chunks/{index}` | 幂等上传分块 |
| `POST /v1/migrations/{id}/uploads/{upload}/complete` | 校验并关闭上传会话 |
| `POST /v1/migrations/{id}/validate` | 无任务副作用的目标导入预检 |
| `POST /v1/migrations/{id}/source-release` | 接收经过认证的源端 fence/停止证据 |
| `POST /v1/migrations/{id}/commit` | CAS 转移执行权并保存目标启动意图 |
| `POST /v1/migrations/{id}/abort` | 查询并安全取消；不能回退已提交迁移 |
| `GET /v1/tasks/{id}` | 执行状态、owner、epoch、当前 attempt |
| `GET /v1/tasks/{id}/events` | SSE 与持久事件重放 |
| `POST /v1/tasks/{id}/messages` | 发送新的用户消息 |
| `POST /v1/tasks/{id}/cancel` | 请求取消，不等于已经确认停止 |
| `GET /v1/tasks/{id}/approvals` | 只读查询未关闭 pending 审批队列（支持 `?attempt_id=` 过滤，跨租户返回 404） |
| `POST /v1/tasks/{id}/approvals/batch-answer` | 次日批量作答（最多 64 条；逐条独立经单条作答门校验/幂等提交，部分失败逐项显式回报） |
| `POST /v1/tasks/{id}/approvals/{approval}/answer` | 带版本和范围的审批回答 |
| `GET /v1/alerts` | 只读查询持久化失败次日可见告警队列（`blocked=true` 时仍可读） |
| `POST /v1/alerts/{id}/ack` | 幂等确认持久化失败告警（不清除 `blocked` 锁存） |
| `GET /v1/tasks/{id}/attempts/{attempt}/barrier` | 查询撤销屏障（draining / drained / unknown_effect_escalated） |
| `POST /v1/tasks/{id}/lease-timeout-sweep` | 触发执行租约与待决审批的到期扫描（超时转未知效果复核） |
| `POST /v1/migrations/{id}/grant` | 签发绑定迁移/策略/TTL 的预执行 grant |
| `POST /v1/migrations/{id}/grant/revoke` | 撤销 grant 并推进 fence/屏障 |
| `POST /v1/migrations/{id}/grant/tighten` | 原子收紧审批策略并撤销旧 grant |
| `POST /v1/tasks/{id}/reverse-migrations` | 创建使用最新状态的反向交接 |
| `GET /v1/tasks/{id}/artifacts` | 已授权文件元数据 |
| `GET /v1/tasks/{id}/artifacts/{artifact}/content` | 按逻辑对象读取内容 |

源端释放可由桌面转发本地 Runner 的凭据，但 Controller 必须验证其来源、任务/epoch、manifest 绑定和有效性。不得接受未认证客户端随意声明 `source_stopped=true`。

M1 实跑在 Controller 实现中新增的内部 Runner 路由（仅供已认证 Runner，不对外暴露）：`POST /internal/runners/{id}/approvals`、`POST /internal/runners/{id}/leases/{lease}/begin`、`POST /internal/runners/{id}/leases/{lease}/settle`。完整外部/内部路由表与 `/v1/capabilities` 输出以 `crates/evoremote-controller/src/daemon.rs` 的 `EXTERNAL_ROUTES` / `INTERNAL_RUNNER_ROUTES` 为准；审批/租约语义与验收见 [docs/17](17-m1-approval-semantics.md) 与 [docs/19](19-m1-run-report.md)。

M3-A 生产化扩展在现有 Controller 上新增只读 `GET /v1/observability` 路由（与 `GET /v1/audit` 一样按已认证设备令牌的租户作用域返回，不暴露跨租户聚合），并在 `POST /v1/migrations` 与 `POST /v1/tasks/{id}/reverse-migrations` 准入路径上返回 429 `quota_exceeded`（拒绝落审计；反向迁移准入额外把仍处于 `Resumed` 的源迁移计为占用 1，见 [docs/20](20-m3-production-expansion.md)）。观测字段、配额策略、部署清单 schema 与验收见 [docs/20](20-m3-production-expansion.md)。

M2 Controller 硬化在现有外部路由上新增：`GET /v1/tasks/{id}/approvals`、`POST /v1/tasks/{id}/approvals/batch-answer`（`BatchAnswerApprovalsBody`，单批上限 `MAX_BATCH_APPROVAL_ANSWERS = 64`）、`GET /v1/alerts`、`POST /v1/alerts/{id}/ack`（`AcknowledgeAlertBody`），并引入服务器侧策略 ceiling 模型（`Authority::register_policy_ceiling`；仅限运维/服务器配置，不可由包声明调用）。详情与未验证边界见 [docs/23](23-m2-controller-hardening.md)。

文件接口接受逻辑 artifact ID，不开放任意宿主绝对路径读取。服务器仍需在实际访问时校验任务授权、对象身份/版本及路径边界。

## 4. 迁移结果与权威状态

状态查询应返回：

- task/execution/migration 身份与当前 phase。
- owner host/runner identity、execution epoch、state version。
- manifest hash、image digest、导入预检状态。
- source release / commit / resume 凭据或可验证引用。
- 当前 attempt 和运行/等待/停止确认状态。
- 阻塞原因、未知效果、可安全采取的下一步。

成功 HTTP 回复不应将后台工作默认为已经完成。采用异步操作记录时，返回 operation ID，再通过状态查询或事件观察结果。

`commit` 回复丢失后，客户端以 `GET migration` 的权威状态为准；不得因为超时就解除本地 fence 或再次启动本地 Agent。

`abort` 仅在证明目标没有提交且不能继续执行之后释放源端。已提交迁移返回明确拒绝，并引导创建反向迁移。

`cancel` 至少区分 requested、acknowledged、exit-confirmed、exit-unconfirmed；具体 enum 待实现。没有 Agent 取消 ACK 时不能伪造 acknowledged，主进程退出也不能自动等同整个工作树停止。

## 5. 事件协议

事件 envelope 建议包含：

- `protocol_version`、`event_id`、`task_id`、`execution_id`。
- `attempt_id`、`execution_epoch`、`cursor`。
- `type`、`occurred_at`、结构化 `payload`。
- 适用时包含 migration/approval/tool-call 身份。

区分三类事件：

1. 迁移事务状态和阻塞事件。
2. kernel 生命周期/审批/审计事件。
3. Agent 内容事件：文本、thought、工具结果、artifact 元数据等。

通过统一身份关联，不把 kernel 审计日志伪称完整 Agent 内容检查点。原始工具参数/输出可能含秘密，按用途和策略选择保存及脱敏；公共订阅和内部审计不应默认拥有同样的权限。

### 5.1 游标与重放

建议游标包含独立的 `stream_epoch + sequence`。`stream_epoch` 是事件时间线的身份，不等于执行权的 `execution_epoch`。

- 先持久保存可恢复事件，再向订阅者发布。
- 断线后从游标重放；网络可能导致重复交付，客户端按事件身份去重。
- 慢订阅者不能阻塞执行；报告 gap，并从持久流补读。
- epoch 不匹配、游标超前、历史压缩或实际序列缺口时，发送 reset 要求重新获取一致快照。
- 不静默忽略缺口，不把旧本机游标直接拼到新远端日志上。
- 事件可见性遵循用户/任务授权；取消授权后应停止交付和后续重放。

快照必须有明确的覆盖游标。获取快照和继续订阅之间不得形成漏事件窗口。日志保留、压缩、事件大小上限和持久化保证尚待实现。

Orca 的 epoch/sequence reset 规则可作为参考，见 [orca/src/main/native-chat/agent-session-journal/replay/journal-cursor.ts:36](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/native-chat/agent-session-journal/replay/journal-cursor.ts#L36)。

## 6. 上传与状态包校验

上传会话绑定用户、migration ID、manifest hash 和总大小；每块记录 index/offset、长度和 hash。

重复上传同一位置与同一内容必须幂等；内容不一致或越界则拒绝，不能用“最后一次写入覆盖”解决冲突。complete 校验整包哈希、缺块、资源上限及格式后，才允许 validate。

对象存储中的 staging 数据不可执行。访问凭据应短期、限对象、限操作，日志不记录完整签名访问地址或秘密。

断点续传只恢复传输，不自动恢复迁移执行。过期 staging 的清理必须查询事务引用，不能删除已提交执行仍依赖的数据。

## 7. 远程审批

审批请求至少包含：approval ID、task/attempt/epoch、grant version、工具范围、目标描述、选项和失效时间。

- 秘密不进入审批 DTO。
- 回答校验当前 epoch、attempt、grant version 和待决状态。
- 旧连接、旧 attempt、撤销后或过期后的回答不能继续授权。
- 客户端离线时保持等待或按明确策略拒绝/过期，不自动批准。
- 迁移旧审批 responder/channel 不可携带，目标重新建立等待机制。
- 原有批准是否可继续使用需按迁移后对象和范围重新验证，不能扩大权限。
- 多选项 provider 权限不能无说明压缩成单个 allow/deny，必须保持正确的选项映射。

EvoBuddy 现有 kernel 已有持久审批和版本校验，但不是完整 provider 多选项 wire 实现，见 [EvoBuddy/crates/eb-kernel/src/approvals.rs:18](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/approvals.rs#L18)。

## 8. 错误与未知结果

建议错误包含稳定 code、可展示 message、结构化 details、operation ID 和是否建议查询权威状态。不得仅凭 `retryable=true` 自动重放具有外部副作用的操作。

需要区分的错误类别：

- 协议/包/检查点版本不兼容。
- Agent 或镜像恢复能力未证明。
- 身份、权限、Secret 引用或路径不允许。
- manifest/hash/大小或资源校验失败。
- stale epoch、CAS 冲突、idempotency key 内容冲突。
- 源端未静止、源状态变化、停止未确认。
- commit 结果未知、已提交拒绝 abort。
- 工具外部效果未知、需要人工复核。
- 事件流 reset 或历史不可重放。

HTTP 状态码的具体映射尚待定稿；不要让传输异常覆盖业务上的已提交状态。

## 9. 认证与信任边界

- 用户/设备与 Runner 使用不同身份，不共用可无限制操作所有任务的 token。
- 所有外部访问经过加密传输和任务授权；不把 localhost bridge 直接绑定到公网作为协议替代。
- 内部控制通道也需认证、绑定 Controller/Runner/容器身份并拒绝旧 epoch。
- 每次读写都做服务端授权，不能信任 UI 隐藏按钮。
- Secret 通过引用解析，按任务最小权限注入；不写入 manifest、日志、命令行或提交记录。
- 认证/配对、token 轮换、撤销、审计留存和租户模型需在上线前明确。

Orca 本机 socket/远程 WebSocket 分层可供参考，但不是本设计的既有协议：见 [orca/src/main/runtime/rpc/server/runtime-rpc-lifecycle.ts:79](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/runtime/rpc/server/runtime-rpc-lifecycle.ts#L79)。

## 10. 协议审计用例

- [ ] 重复创建、上传、release、commit、start：同一逻辑操作不产生第二个 writer。
- [ ] 相同去重键不同请求内容、旧 epoch 和旧 CAS 版本被拒绝。
- [ ] commit 成功后丢回复，查询得到 committed，客户端不回退本地执行。
- [ ] abort 回复丢失或目标失联时保持源 fence，不假设目标不存在。
- [ ] SSE 断线、重复、慢消费者、reset、压缩和快照/订阅边界不丢状态。
- [ ] 旧审批、过期审批、撤销授权、多选项映射和离线审批行为正确。
- [ ] 任意路径、跨任务文件、上传越界和 escaping symlink 被拒绝。
- [ ] Runner 身份错误、旧启动消息和重复消息不绕过执行权。
- [ ] 协议版本兼容与 provider 检查点兼容分别验证。

## 11. 生产协议约束与待定决策

### 11.1 身份、授权与策略

所有外部和内部请求从已认证主体推导租户及授权范围，客户端提供的租户/任务/对象 ID 只作定位，不是权限凭据。用户、设备、源 Runner、目标 Runner 和 Controller 使用独立身份；凭据限定用途、对象、生命周期和接收方，需支持撤销与轮换。查询返回的 release/commit 凭据若可用于授权，不得向普通观察者泄露；状态接口可返回无敏感内容的可验证引用。

策略由组织、项目及任务等层级组成；低层不得放宽上层禁止项。执行、迁移预检和审批绑定策略版本及生效范围。策略收紧、撤权与审批竞争时，由权威状态原子裁决；拒绝旧版本、旧 attempt 的迟到答复。已开始的外部操作不能假装撤销成功，按实际能力停止或进入复核。策略合并细节及运行中强制执行方式是上线前决策，首期不支持的策略必须显式拒绝。

### 11.2 状态转移、证据与恢复

- `Ready` 凭据须绑定规范编码的 manifest 摘要、migration、源/目标、镜像和策略版本；`source-release` 同时绑定源 Runner 身份、旧 epoch、停止证据和同一摘要。摘要只证明内容一致，不证明来源；签名或认证通道的身份、受众、有效期、重放保护和密钥撤销另行规定。机密凭据不得写入普通事件和日志。
- `commit` 与 `abort` 在权威存储中互斥。`SourceReleased` 后 abort 仅在架构文档 10.4 的条件成立时允许；abort 成功和源端解冻是两个需分别持久化、可重试并经认证的步骤。commit 或 abort 结果未知时继续冻结；已 commit 必须通过新反向迁移回收执行权。
- 每次目标尝试绑定稳定 `attempt_id` 和调度平台实例 ID；启动意图、平台创建、Runner 身份绑定、Agent 恢复分别确认。重试先查询同一实例，状态未知不新建 writer。服务重启、平台 API 超时及节点失联不等于退出。
- 控制面恢复或重建须轮换/撤销旧 incarnation 的授权并隔离旧 Runner；仅恢复一个旧 epoch 数值不能证明安全。具体机制和灾备恢复顺序在生产前完成设计和故障演练。

### 11.3 数据与版本

状态包清单须声明摘要算法、规范编码、文件类型和元数据语义；以抗碰撞摘要校验完整字节。上传限额按租户和任务实施，重复分块的重叠、索引/偏移、整包长度和并发 complete 必须有明确原子规则。对象存储内容以加密和访问控制保护；校验不等于内容可信或无秘密。

明确 API、包、检查点与镜像的兼容矩阵，以及控制面滚动升级期间的读写兼容、schema 迁移、回滚、弃用和安全撤销行为。交接在创建时固定能力/profile/策略版本；目标不能满足时阻塞，不能静默降级。长时间暂停的旧任务无法在当前镜像恢复时应保留诊断并提示处理，不自动抹除状态。

### 11.4 生产验收补充

- [ ] 跨租户任务、审批、事件、对象存储和 Runner 操作均被拒绝；撤权后已有订阅和下载不能继续获得未授权数据。
- [ ] `SourceReleased` 后 commit/abort 并发、回复丢失和源端重启不会同时恢复源和目标；同一凭据跨任务、跨 epoch、过期或重放被拒绝。
- [ ] 创建容器成功但记录或确认丢失、Runner 重启、节点隔离失败时，不产生第二个 writer。
- [ ] 权威库/对象存储不一致、磁盘满、outbox 重放与恢复旧备份时，不静默丢失状态或复用旧执行权。
- [ ] 审批、工具执行和策略撤销竞争时不使用旧授权；无法强制的网络/工作区策略不会被报告为已强制。
- [ ] 安全审计、用户事件和诊断日志分别验证授权、敏感数据处理和保留；不以实时 SSE 代替长期审计。
