# EvoRemote 架构与任务交接设计

- 日期：2026-12-18。
- 状态：设计草案；仅保存设计，未实现、未构建、未进行迁移实验。
- 开发语言：Rust。
- 目标：将 EvoBuddy 本机已经开始执行的长任务交接给服务器上的标准化容器；交接成功后，关闭个人电脑不影响远端任务。
- 关联文档：[协议设计](02-protocol.md)、[共享 crate 与实施审计](03-shared-crates-and-audit.md)。

## 1. 范围与基本区分

| 能力 | 含义 | 是否满足本项目目标 |
|---|---|---|
| 远程控制 | 另一台设备操作原机器上的进程 | 否，原机器仍须在线 |
| 远程优先执行 | 新任务一开始就在服务器运行 | 是必要基础，但不是已有任务迁移 |
| 检查点交接 | 停止源端写入，导出状态，在目标恢复并转移执行权 | 本项目目标 |
| 同机热交接 | 替换控制程序，继续连接同一台机器上的原进程 | 不能直接满足跨主机目标 |
| 上下文接力 | 新会话读取旧记录继续工作 | 有损降级，不能冒充原生恢复 |

本设计不提供 macOS/Windows 到 Linux 的进程内存、PID、打开的管道或任意子进程现场迁移。运行中的外部命令应完成、被确认停止，或进入人工复核，不能把命令记录当作可重放指令。

首期限制为一个经过验证的 Agent、一个镜像 profile、一个工作区和一个远端容器。尚未选定首期 Agent；必须先完成原生状态可携带性实验。默认不把 dsh 桥接、Lingma 专有流程、外部工作台插件、Wayland/GUI 桌面或任意后台服务迁移纳入首期承诺。

## 2. 证据基线与已有能力

源码基线取自当前目录中的实际仓库，不混用其他 worktree：

| 仓库 | 完整提交 | 工作区 |
|---|---|---|
| EvoBuddy | `c99948aa8676c6be3bf37288944de0186c8698ac` | 记录设计前 `git status --short` 无输出 |
| Orca | `5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a` | 记录设计前 `git status --short` 无输出 |

以下结论是静态源码证据，不是运行测试结果：

1. EvoBuddy 的 `AnswerSource` 有启动、工作区、路由和权限上下文，但没有导出/导入检查点接口。见 [EvoBuddy/crates/eb-api/src/lib.rs:257](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/lib.rs#L257) 和 [启动契约:292](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/lib.rs#L292)。
2. ACP 实例维护一个内存会话；Router 按 Agent ID 缓存实例。当前结构不能直接作为服务器多任务隔离模型。见 [ACP 会话字段:210](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/plugins/eb-plugin-acp-agent/src/lib.rs#L210)、[Router 缓存:324](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/router.rs#L324)。
3. ACP Client 的文件和终端方法在当前宿主执行；只迁 Agent、不迁工具宿主仍会依赖本机。见 [ACP 请求处理:1070](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/plugins/eb-plugin-acp-agent/src/lib.rs#L1070)。
4. 桌面任务持久化是字段白名单，不保存文件注册表和阅读快照，也不是完整执行检查点。见 [任务保存:33](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/state.rs#L33)。
5. `eb-kernel` 已是无 GTK 的独立内核，但桌面依赖未接入它，ACP Factory 仍是 stub。见 [内核入口:1](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/lib.rs#L1)、[桌面依赖:50](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/Cargo.toml#L50)、[ACP stub:181](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/agent.rs#L181)。

因此本项目不能把当前任务历史文件、`session_id` 或已有 kernel 快照直接标记为跨主机可恢复状态。

## 3. 系统组件与职责

```text
EvoBuddy 桌面
  ├─ 本地执行 / 迁移入口 / 用户确认
  ├─ EvoRemote Client：控制请求、事件、审批、文件
  └─ 本地 Runner：共享执行核心、工具宿主、检查点适配器
            │
            │ 控制请求 + 状态包上传
            ▼
EvoRemote Controller
  ├─ 认证、任务登记、迁移事务、执行权与版本校验
  ├─ 镜像选择、容器生命周期、资源与网络策略
  ├─ 持久状态数据库、对象存储、工作区/状态卷
  └─ 远程审批与事件分发
            │ 授权、启动、查询、停止
            ▼
每任务容器 / Pod
  └─ Remote Runner
       ├─ 与本地相同的执行核心
       ├─ Agent 原生恢复适配器
       ├─ ACP / provider 原生协议
       └─ 容器内文件、终端、工具与 MCP 连接
```

### 3.1 执行核心

本地和远端复用同一套内核、Agent 会话实现、进程管理、工具与交接校验。桌面渲染和服务器部署是不同适配层，不各自实现一套任务状态机。

桌面订阅者的连接生命周期不能持有远端执行生命周期。远端 Runner 由服务管理，用户断网、关闭窗口或关机只影响观察和审批连接。这是用户明确选择交接后的新运行模式，不改变 EvoBuddy #55 已确认的本地默认：启动控制会话退出时请求取消所属 Run。服务控制会话的创建、采纳和失效规则必须显式实现和验证，不能仅将桌面控制句柄丢弃或伪装成长连接；控制服务自身失效时仍按核对、冻结和取消策略处理，不默认恢复执行。

### 3.2 Controller

Controller 是跨主机执行权和迁移状态的权威来源；每个 Runner 内的 kernel 负责当前执行环境的本机状态。不能把 kernel 的本机目录锁用于集群互斥，也不能让各 Runner 各自判断远端失联即释放所有权。

Controller 不应直接操作 GTK `App` 或桌面任务 JSON。EvoBuddy 将桌面对象映射为稳定任务身份，Controller 通过明确的协议和交接包工作。

### 3.3 工具宿主

ACP `fs/*`、`terminal/*` 及允许的工具调用必须在当前执行环境完成。远端 Runner 不回调笔记本来完成文件写入或命令执行。

MCP 配置需要区分容器内 stdio 服务、远程服务与无法迁移的本机连接。只传配置引用或已审计的结构化描述，远端重新建立连接；不迁移原连接、管道或未决请求。

## 4. 标准镜像契约

采用公共基础镜像加已验证的 Agent/toolchain profile，而不是一个无限扩张、装入所有 Agent 的镜像。

每个 profile 必须记录：

- OCI 镜像 digest；执行时按 digest 固定，不只按可变 tag。
- Linux 基础系统、CPU 架构、Runner/协议版本。
- Agent、适配器、编译器与依赖工具版本。
- 用户、locale、PATH、工作区/状态/临时目录约定。
- 能力清单：原生恢复、暂停/静止、取消确认、退出探测、并发上限。
- 审计记录、SBOM、镜像签名/来源及漏洞检查结果。

预装工具不等于项目依赖已经满足。迁移预检还需确认项目依赖、网络源、架构、原生库和恢复状态格式；需要安装的依赖先在 staging 环境解决，不能在未获执行权时启动任务副作用。

镜像内不包含用户代码、会话历史、用户 HOME 或凭据。凭据由服务器按任务授权从 Secret 引用注入，不能整体复制本机配置目录。

建议的容器策略：非 root、只读根文件系统、独立可写 workspace/state/tmp、移除 capabilities、no-new-privileges、资源与网络限额；不挂载 Docker socket、宿主 HOME、宿主 PID namespace，不使用 privileged 模式。

普通容器不等于完备安全边界。面向不可信代码或多租户时，应评估 gVisor/Kata 等隔离方式。具体部署方式、配额、网络策略与镜像签名方案尚待实现和审计。

## 5. 任务身份和状态包

### 5.1 逻辑身份

- `task_id`：用户任务的稳定身份，跨机器保持。
- `execution_id`：本次任务执行链的身份。
- `attempt_id`：一次实际运行实例；停止后重新启动会产生新 attempt。
- `migration_id`：一次交接事务。
- `execution_epoch`：写权限代际，由权威控制面递增。
- `state_version`：单条权威状态的 CAS 版本。

provider session 的原生 ID 独立记录；是否能够保持同一原生会话取决于适配器和实际验证。不要把任务连续性、provider 会话连续性和进程连续性混为一谈。

### 5.2 状态包内容

| 类别 | 内容 |
|---|---|
| manifest | 包格式版本、任务/执行/迁移身份、源平台、镜像 digest、Agent/适配器版本、内容哈希与大小 |
| task state | 目标、约束、计划、当前阶段、已完成/剩余工作、最近用户指令 |
| provider state | 适配器确认可携带的原生检查点、会话身份与必要状态文件 |
| workspace | 一致性快照：跟踪文件、未提交改动、选择纳入的未跟踪文件、删除记录、必要 Git 数据 |
| tool ledger | call ID、结果、退出状态、外部效果是否已确认、是否允许重试；敏感参数按策略处理 |
| events | 可恢复的执行内容快照和事件游标；不把原机器的进程记账当作目标活进程 |
| policy | 工具、路径、网络、资源限制，以及需重新确认的审批范围 |
| artifacts | 逻辑路径、内容哈希、来源和元数据 |
| secret refs | 凭据/profile 引用，不是秘密值 |

不纳入：PID、进程句柄、Rust channel、审批 responder、打开的 socket、窗口、inode 授权、桌面阅读缓存或未经选择的整个 HOME。

### 5.3 一致性与路径

工作区通过逻辑 ID 加相对路径表达；源根目录和容器根目录分别记录。provider 检查点中的路径由适配器结构化转换，不在任意历史文本上做全局字符串替换。

快照必须在所有相关写者静止后获取，或使用可验证机制检测变化并重建。外部编辑器、子 Agent、后台命令和 MCP 都可能破坏一致性；单独暂停主 Agent 不足以证明工作区冻结。

不要求为了迁移强制 commit/push，也不更改用户分支。目标写入新 staging 根，不覆盖已有远端工作；返迁不覆盖本机后来新增的修改。

导入时拒绝路径穿越、逃逸符号链接、设备文件、超额大小及不符合哈希的内容。解包与最终写入仍需防范路径替换/TOCTOU；允许的链接规则需明确测试。

本机基于 inode/对象身份的文件授权不直接迁移到容器。远端对象须按逻辑范围和当前对象重新建立授权；预览文件授权也不能误用为 Agent 执行授权。

## 6. 执行权交接事务

建议的主状态链：

```text
Preparing → Quiescing → Exporting → Validating → Ready
         → SourceReleased → Committed → Resumed
```

辅助状态包含 `Aborted`、`Blocked`、`NeedsReview`。这是拟议协议状态，不是已有实现。

### 6.1 Preparing

创建迁移事务、登记源端执行身份，预检镜像与恢复能力，准备目标容器/卷。登记源 owner 必须校验已有权威状态，不能覆盖同任务已经存在的远端 owner。

本地任务可继续运行；目标只能准备环境，不能启动可产生任务副作用的执行。

### 6.2 Quiescing / Exporting

停止新任务派发和新工具调用，等待或确认停止已有工具、子 Agent、后台进程与连接写者。

由 Agent 适配器定义可验证的暂停、落盘、导出顺序。不能假定 `cancel()` 等于安全暂停，更不能在销毁进程后才发现没有可恢复检查点。

取得一致工作区、原生状态、工具效果账本与事件边界，生成 manifest 和内容哈希并上传。无法确认的外部效果进入复核，不自动重放。

### 6.3 Validating / Ready

目标验证版本、哈希、包边界、路径、依赖、策略及秘密引用，完成无任务副作用的导入预检。

目标返回绑定 `migration_id + manifest hash + image digest` 的 Ready 凭据。目标此时没有任务写权限。

### 6.4 SourceReleased

源端持久化本地 fence，使旧 epoch 不再接受新的变更操作；停止原执行及相关进程树，并收集退出或其他足以排除旧写者的证据。

只有真正达到源端释放条件，才能提交源端释放凭据。超时、失联、租约过期或主进程退出不自动证明所有写者已停止。

### 6.5 Committed

Controller 在持久事务内通过 CAS 将 owner 从源端改为目标并递增 `execution_epoch`，保存提交凭据和一次性的逻辑启动意图。

目标 Runner 只接受符合当前 epoch 和权威迁移状态的启动；重复提交或重试启动不得创建第二个执行实例。执行层幂等不等于任意外部副作用 exactly-once。

fencing 能拒绝经过受控 Runner 的旧请求，但不能让任意 Agent 已发出的外部请求失效；这正是源端停止证明和未知效果复核不能省略的原因。

### 6.6 Resumed 与关机提示

只有以下条件全部成立，桌面才能提示“迁移完成，可以关机”：

- Controller 已持久提交目标 owner 与新 epoch。
- 目标已成功恢复并产生受认可的运行确认，或处于明确、持久的远端等待审批状态。
- 状态包、工作区和目标执行不依赖笔记本继续在线。
- 源端旧执行已被 fencing 且停止条件已证明。

“容器已启动”“上传完成”“目标返回 Ready”都不是迁移完成。

## 7. 失败与回滚

| 失败点 | 安全处理 |
|---|---|
| 源端尚未释放，目标预检失败 | 确认目标无有效执行/提交后取消事务，恢复源端；保留诊断 |
| 源端静止但快照发生变化 | 重建快照或暂停交接，不接受不一致包 |
| 无法确认源端进程树/外部效果停止 | 不授予目标写权限，进入 Blocked/NeedsReview |
| SourceReleased 后 commit 回复丢失 | 查询权威状态；不自行恢复旧本地执行 |
| commit 已持久成功但目标启动失败 | owner 仍属远端；确认旧目标 attempt 不会继续写后，再恢复/重试 |
| 目标节点失联 | 不能仅凭 heartbeat 过期另起 writer；取得节点/容器停止或隔离证据 |
| 用户要求回到本机 | 使用最新远端检查点进行新的反向交接和新 epoch，不恢复旧本机快照 |
| 文件回滚成功但外部请求结果未知 | 文件回滚不撤销外部效果，保持复核 |

源端冻结的解除必须绑定已证实的目标状态。网络异常不是“目标不存在”，客户端超时不是“提交失败”。

## 8. Orca 可借鉴与不可等同的部分

Orca 参考结论限定于上述源码基线：

- 远程运行：server 拥有项目、终端与 Agent，客户端只是 UI。见 [运行方式:53](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/docs/site/content/docs/ways-to-run.mdx#L53)。
- 环境配方：按工作区调用 create/suspend/resume/destroy；可接 Docker 等环境，但不是完整主动任务迁移。见 [环境配方:84](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/docs/site/content/docs/ways-to-run.mdx#L84)、[memoryPause 声明:68](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/environment-providers/shell-recipe-driver.ts#L68)。
- 同机热交接：新 daemon 导入状态并连接原 Rust PTY host，旧进程没有跨主机搬移。见 [交接阶段:207](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/daemon/launch/daemon-live-handover.ts#L207)、[同一 host 的采用:193](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/daemon/terminal-host/terminal-host-handover.ts#L193)。
- catalog 迁移：stage/commit/readback、持久凭据、仅在目标不存在时释放源 fence，可借鉴事务语义。见 [提交:119](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/managed-server/migration/cutover/orcad-migration-cutover-coordinator.ts#L119)、[取消:145](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/managed-server/migration/cutover/orcad-migration-cutover-coordinator.ts#L145)。
- 活动工作阻塞：WSL 项目迁移会阻塞 working/waiting/blocked Agent、未知进程和活动 dispatch。见 [静止判定:43](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/src/main/persistence/moving-wsl-projects/quiescence/wsl-move-terminal-gate.ts#L43)。
- 上下文 handoff：启动新 Agent 并注入有限上下文，不是原生 resume。见 [Codex handoff:58](https://github.com/stablyai/orca/blob/5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a/docs/site/content/docs/agents/codex.mdx#L58)。

未在已检查源码中发现完整的本机活动 Agent → 标准远端容器检查点交接链路；这不是对整个仓库所有可能路径的绝对不存在证明。

## 9. 开工前的未决项与审计门槛

- [ ] 选定一个首期 Agent，验证同机、跨目录、跨 host 和目标 Linux 镜像中的原生恢复。
- [ ] 明确检查点包含哪些隐式 HOME/数据库/账户状态，是否允许导出，是否能排除秘密。
- [ ] 验证 quiesce/取消/退出的实际语义，以及子 Agent 和工具树停止证据。
- [ ] 确定镜像 profile、架构矩阵、持久存储和容器隔离方案。
- [ ] 明确 Controller 状态事务、源端凭据认证与目标启动幂等机制。
- [ ] 对 SourceReleased/Committed 边界注入丢回复、重启、断网和节点失联。
- [ ] 在成功交接后实际切断笔记本连接，证明任务和文件操作继续发生在远端。

在这些门槛通过之前，不发布“无损迁移任意 Agent”“任意进程可续跑”或“外部副作用 exactly-once”的产品承诺。

## 10. 生产演进基线（设计约束，非已实现能力）

本节规定首个生产版本之前必须成立的边界；不要求首期实现多集群或完整企业控制台。与 #55 的本地运行契约冲突时不得擅自改变上游行为，须先明确并验证远程模式的控制主体。

### 10.1 控制域、身份与隔离

- 本地独立任务在登记前由本地执行服务管理，不假装受远程 Controller 管辖。登记须绑定经认证的设备、租户和稳定任务身份；冲突不得覆盖已有记录。只有完成纳入控制域及权威 owner 建立后才使用跨主机 epoch；登记过程失败时源端行为与可见状态必须明确定义。
- 控制域内每个执行链恰有一个权威 owner；网络分区或状态未知时不授权新 writer。恢复连接须先核对权威状态，本地不得以缓存、超时或旧凭据自行恢复写入。执行权安全优先于可用性。
- 从首期建模 `tenant_id`、项目/工作区、用户、设备和服务主体及其归属关系；单租户部署也使用明确的默认租户。每个任务、迁移、attempt、包、事件、审批和 artifact 均有租户归属；认证上下文决定租户，不信任客户端提交的归属。租户、项目、任务级授权分别校验；首期不宣称已实现 SSO 或多租户隔离认证。
- 逻辑身份与访问凭据分离。现有 kernel ID 由时间、进程和计数器构造，只是本机对象标识，不作为密钥、认证令牌或跨节点唯一性保证；远程身份生成、冲突检测和迁移映射必须另行设计。见 [内核 ID:20](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/id.rs#L20)。

### 10.2 可强制的执行权与信任边界

Controller 对平台托管的状态、工作区和受控工具网关检查租户、attempt、owner、epoch 和策略版本；这不等于能阻止不经过网关的外部访问。Runner 凭据和存储/网络授权应任务级、短期、可撤销或可隔离。必须逐 profile 声明 Agent 能否绕开工具网关、访问网络或凭据：不能强制时标记限制，并在不满足所需策略时拒绝执行；不可把 cwd、Git worktree 或容器描述为完整安全沙箱。已发出的请求无法普遍撤回，未知效果仍须核查。

生产启用前定义威胁模型：用户代码、Agent、插件、MCP、镜像构建者、Runner 和控制面各自的信任等级；容器逃逸、跨租户访问、包污染、网络出口、供应链和秘密泄漏均需覆盖。按信任等级决定普通容器是否足够；隔离方案须实测而非只记录配置。

### 10.3 持久化、灾备与失效安全

- 同一权威事务原子保存 owner/epoch、迁移阶段、CAS 版本、启动意图、幂等记录及可恢复状态变更；跨数据库与对象存储不假定分布式原子提交。对象先暂存并验证，再由事务引用；回收须确认没有活动引用。事件以事务性 outbox 或等效机制与权威变更关联，发布可重试且消费者去重。
- 目标启动是外部操作：使用稳定 attempt ID 和平台实例身份；启动成功但确认丢失时先按身份核对，未知则冻结，不盲目启动第二个实例。仅在旧实例已证明停止或隔离且策略允许时创建新 attempt。
- 恢复旧数据库备份可能回滚 epoch 和撤销记录。上线前必须定义控制面 incarnation、旧凭据吊销、旧 Runner 隔离、备份一致性与恢复核对流程；恢复后在证明旧执行不可写之前不重新授予执行权。RPO/RTO 和备份方案由部署决策确定并通过演练验证。
- 持久化失败、磁盘满、对象缺失或日志损坏不得当成空状态。停止产生新的受控副作用，尽力保留已有运行/取消信息，显式进入阻塞或核查；无法可靠记录时对外暴露服务故障，不能假装成功。

### 10.4 快照、取消与返迁

- 静止覆盖快照开始至源端释放的整个区间。首期须选定可实际验证的机制：隔离副本、具一致性语义的文件系统快照，或覆盖读取期间及读取后变化的检测/重建机制；无法约束或验证外部编辑器、子进程和 MCP 写者时阻塞。单纯暂停主 Agent 或读取前后检查时间戳不足以证明一致。
- `SourceReleased` 之后、commit 之前允许中止的前提：Controller 在同一权威事务中裁决 abort 与 commit 互斥，记录目标不可启动和已中止，并颁发绑定事务、源身份、epoch 和 manifest 的可验证恢复凭据。源端重启后仅凭已认证权威结果和该凭据解除持久 fence；回复丢失或目标状态未知继续冻结。若无法实现上述证明，首期直接禁止该阶段自动解除 fence，进入人工处理。
- 路径与文件快照契约需明确权限/可执行位、大小写与 Unicode 冲突、链接、Git worktree/submodule/LFS、非 Git 项目、大文件和外部挂载；首期不支持的形态在预检明确拒绝。返迁对比本地基线、当前本地与最新远端，冲突须经用户处理，默认不覆盖。

### 10.5 数据治理与运维

工作区、provider 状态、事件和工具输出都可能含秘密；不主动打包凭据不等于包内无秘密。定义数据分类、用户确认、传输与静态加密、密钥管理、访问/导出授权、保存期限、删除和审计；无法安全导出必要 provider 状态时阻塞，不复制整个 HOME。审计元数据、可回放用户事件和诊断日志分开定义权限与保留策略；脱敏无法保证彻底清除秘密。

生产发布前另行确定资源配额、调度公平性、最大包/事件大小、背压、存储容量报警、任务取消与清理、运行观测、备份演练、升级回滚和故障响应；单容器 PoC 不宣称满足这些运营要求。
