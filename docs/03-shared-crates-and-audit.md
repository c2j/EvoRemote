# 共享 Rust crate、实施顺序与审计清单

- 日期：2026-12-18。
- 状态：源码分析与实施提案；本次只创建文档，未抽取 crate、初始化 Cargo 项目、运行测试或修改 EvoBuddy/Orca。
- 基线：EvoBuddy `c99948aa8676c6be3bf37288944de0186c8698ac`；Orca `5f8f45dfdefc76b3ee165eac29b1ff744afe6b5a`。
- 关联：[架构与交接设计](01-architecture-and-handoff.md)、[协议设计](02-protocol.md)。

## 1. 复用原则

独立项目不等于复制代码或立即拆出第三个公共库仓库。共享本地与远端真正执行任务的核心；GTK 和服务器部署是适配层。

优先复用现有 crate，然后按实际依赖抽取。不要为每个文件建立 crate，也不要让 EvoRemote 引入整个 GTK 宿主。共享 Rust API、远程 wire 协议和检查点格式是不同边界。

当前 workspace 包含 eb、eb-api、eb-kernel 和六个插件。见 [EvoBuddy/Cargo.toml:10](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/Cargo.toml#L10)。

## 2. 现有模块的复用判断

| 模块 | 复用判断 | 必要条件与限制 |
|---|---|---|
| eb-kernel | 直接复用优先 | 接入真实 Agent Factory；调整服务持有的执行生命周期；不是集群锁或 provider 检查点 |
| eb-api | 短期可依赖，长期精简 | 无 GTK 但有 rutis、桌面 App/Task/Route 与运行时 responder；不能整体作为服务器领域模型 |
| ACP 插件 | 核心高度可复用 | 协议/会话与插件入口分层；任务隔离；注入工具、审批和配置；增加经过验证的恢复适配 |
| AgentRuntime | 可抽取运行调度 | 抽取无 GTK 的线程/启动逻辑，不搬整个桌面 Runner |
| ProcessSupervisor | 适合独立 crate | 注入日志/环境/生命周期；移除桌面全局注册耦合；保留平台行为和线程寿命约束 |
| agents 清单/解析 | 可放共享运行时模块 | 解析与检测路径/配置来源分离；容器按 image profile 验证，不当作自动安装器 |
| router | 选择逻辑可复用 | 不共享全局 HOME 配置、权限或按 Agent 缓存的会话；dsh/demo 等宿主专属入口留适配层 |
| Custom Model/tools | 可后续抽取 | 明确事件与审批接口、每任务策略；工具进程账本和真实退出语义补齐 |
| workspace/artifact 数据 | 部分抽取 | 稳定 ID、逻辑路径、内容描述可共享；桌面缓存和对象授权不可直接迁移 |
| state.rs | 不作为迁移存储复用 | 当前历史白名单不是执行检查点；保持桌面历史与新执行状态各自清晰 |
| GTK Runner/面板/设置 | 留桌面端 | 转换共享执行事件、展示和收集用户回答 |
| ext-loader/nav/notices/composer | 首期不引入 | 外部插件运行时可另行评估；桌面贡献与工作台渲染不是任务迁移必需 |

### 2.1 现有 kernel 的证据与缺口

`eb-kernel` 不依赖 GTK/glib/rutis，已经有 IDs、Run/Task/Dispatch/Worker、审批、事件与目录 owner。见 [内核入口:1](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/lib.rs#L1)。

执行前保存 dispatch intent 后调用 factory.spawn，见 [执行边界:617](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/kernel.rs#L617)。

但桌面仍注册 AgentRouter，而不是 kernel，见 [宿主安装:45](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/host.rs#L45)。ACP Factory 是拒绝执行的 stub，见 [Factory:170](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/agent.rs#L170)。

重启 reconcile 会将未决 dispatch 标为 NeedsReview、未知 worker 标为 ExitUnconfirmed，并冻结 Run，不自动续跑。见 [恢复逻辑:1571](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/kernel.rs#L1571)。

kernel 快照使用临时文件、文件 sync_all 和 rename；事件追加使用 flush。当前源码不足以证明快照/事件联合事务或所有掉电场景的持久性，不应写成这些能力已完成。见 [store.rs:251](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/store.rs#L251)。

### 2.2 事件和审批边界

kernel 的持久事件主要是生命周期和审计元数据，不是完整 provider 内容历史。见 [events.rs:37](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/events.rs#L37)。

`eb-api::AgentEvent` 包含内容事件，但权限事件带运行时 responder，不能直接作为网络 DTO。见 [AgentEvent:59](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/lib.rs#L59)、[PermissionResponder:133](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/lib.rs#L133)。

应保留生命周期事件与内容事件两条明确的流，通过 task/execution/attempt 关联。后端权限选项要正确映射至持久审批和远程回答，不能丢失 provider 原有语义。

### 2.3 多任务和依赖注入

ACP 实例只有一个 session，Router 按 Agent ID 缓存；不同任务不能共享取消状态和 provider 会话。见 [ACP 字段:210](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/plugins/eb-plugin-acp-agent/src/lib.rs#L210)、[Router cache:324](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/router.rs#L324)。

共享不可变的安装信息、能力描述和工厂；每个执行链/attempt 拥有会话、工具表、权限和检查点状态。任务 ID 应采用稳定身份，不能传桌面数组下标作为跨机器身份。

当前 tools 的权限模式是 Router 全局状态。见 [工具 gate:224](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/tools/mod.rs#L224)。共享层应接收每任务 policy、workspace/state/log 路径、Secret resolver、MCP 描述及审批服务；不得让一项全局自动批准影响其他任务。

### 2.4 进程与平台边界

Supervisor 的常驻 spawner 线程是 Linux PDEATHSIG 的关键前提；抽取时不能让该线程在 spawn 后立即退出。见 [process_supervisor.rs:1](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/process_supervisor.rs#L1)。

进程契约与实现可抽取，rutis provide/get 留在桌面注册层。见 [process.rs:67](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/process.rs#L67)。

当前 ACP 直接持有 Child，Drop 时 kill/wait，不是已经使用 Supervisor 的适配器。见 [ACP Drop:1268](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/plugins/eb-plugin-acp-agent/src/lib.rs#L1268)。新的真实 Factory 仍须接入统一进程管理并验证子进程树，而不是只做事件类型转换。

当前 Custom Model 使用 curl，后台命令使用 sh，运行环境依赖应纳入镜像 profile。后台 JobTable 是内存对象，不是可恢复执行记录。见 [custom_model.rs:1](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/custom_model.rs#L1)、[tools/exec.rs:144](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/tools/exec.rs#L144)。

### 2.5 桌面与文件边界

`Store = Rc<RefCell<App>>` 是桌面共享模型；Task 混合面板与执行数据。见 [model.rs:18](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/model.rs#L18)。

AgentRuntime 的线程调度可以抽取，但 Runner 直接持有 GTK window、Refresher、Store 和权限桥。见 [agent.rs:44](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/agent.rs#L44)、[Runner:251](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/agent.rs#L251)。

文件注册表的授权绑定本机对象身份，不能把这些 grant 复制为容器对象授权。见 [files.rs:19](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/files.rs#L19)。共享内容哈希与逻辑路径，不共享 PID、inode、缓存或权限 responder。

## 3. 建议最终 crate 边界

以下除 eb-kernel 外均为拟议边界，不代表项目中已有实现：

| crate | 职责 | 来源与依赖原则 |
|---|---|---|
| eb-kernel | 本执行环境的生命周期、dispatch、审批、审计、未知状态恢复 | 复用已有；不依赖 GTK/HTTP/容器平台 |
| eb-agent-runtime | 运行调度、真实 Factory、Agent 会话、ACP、后端选择 | 从宿主/插件抽取；依赖 kernel 和进程层；tools 初期作为内部模块 |
| eb-process | 进程契约、管道、退出与树清理、平台实现 | 从现有 Supervisor 抽取；不依赖 UI、部署 API |
| eb-agent-api | 精简的内容事件、权限数据、后端能力与上下文契约 | 后续从 eb-api 抽取；不搬 App/Route；不重复创建已有 kernel IDs |
| eb-handoff | 包 schema、内容清单、哈希、路径、静止/交接规则与适配契约 | 主要新增；不包含容器平台和租户部署逻辑 |
| evoremote-protocol | 版本化外部请求/响应/事件/错误 DTO | 新增；显式 wire 合同，不直接公开全部内部对象 |
| evoremote-client | HTTPS/SSE、上传下载、重连与权威状态查询 | 新增；无 GTK，方便桌面/CLI 使用 |

初期可保留 eb-api 依赖和 ACP 插件实现，通过薄适配器接入真实 Factory；只有耦合造成实际问题时才抽出 eb-agent-api。不要先做全项目重构。

Controller 负责容器、数据库、对象存储、租户/授权和跨主机 owner。Runner 负责真实执行；两者不能因为共用 crate 就混成同一类生命周期。

```text
EvoBuddy GTK 适配层              EvoRemote Remote Runner
         │                               │
         └────── eb-agent-runtime ────────┘
                      ├─ eb-kernel
                      ├─ eb-process
                      └─ 后端与工具模块

本地 / 远端交接 ─ eb-handoff
桌面远程访问 ─ evoremote-client ─ evoremote-protocol ─ Controller
```

## 4. 执行生命周期必须修正的语义

当前 kernel 的 Control session 关闭会取消它拥有的 Run，Observer 关闭不取消。见 [session_closed:285](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/kernel.rs#L285)。

远程 Runner 应由服务持有长生命周期控制身份；桌面连接只是观察和授权入口，或者后续引入明确的服务 owner 类型。不能将用户网络连接直接映射为任务执行 owner。

当前本机 owner.lock 使用 PID 存在性和目录文件互斥，不是跨主机 fencing。见 [owner.rs:75](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/owner.rs#L75)。新 Controller 需建立独立的 execution_epoch/CAS/提交凭据机制，不把本机锁文件装入交接包。

## 5. 共享库仓库与版本管理

首选先将共享 crate 留在 EvoBuddy 仓库，EvoRemote 通过固定完整 commit 的 Git 依赖使用；本地联调可以使用 path 依赖。不要使用长期浮动 branch 作为发布依赖，也不把相同源文件复制到两个项目分别维护。

独立公共库仓库或包发布可在边界稳定后决定。迁出时必须同时处理现有 vendored rutis/path 依赖和 Cargo workspace 版本继承，不能只复制 crate 子目录便假定可发布。

审计记录应包含共享库 commit、依赖锁定信息、镜像 digest、Runner/Agent/适配器版本，以及测试实际覆盖的平台。产品版本、共享 crate API 版本、wire 版本和包版本分别记录。

EvoRemote 当前只建立目录和设计文档，不默认初始化 Git、Cargo、CI、远程仓库或发布配置。

## 6. 渐进实施顺序

### P0：可携带性实验

先选一个 Agent，证明安全停止、原生导出、工作区依赖和目标 Linux 导入续做。分别测试同机、跨目录与跨 host；验证隐式 HOME/数据库依赖和秘密处理。无法证明原生恢复时明确阻塞或经用户选择上下文接力，不能悄悄降级。

### P1：共享无界面执行链

复用 kernel，抽 ProcessSupervisor 和无 GTK 运行调度，接入真实 ACP Factory。先跑通一个后端，不同时迁移全部 router/dsh/Custom Model。

建立每任务会话、稳定身份和注入配置/权限；桌面适配层与无界面 Runner 使用同一条执行链。保留桌面渲染与历史保存，不把 UI 对象放进公共运行时。

### P2：单容器远程优先执行

构建一个固定 digest 的 profile，Controller 管理一个任务容器、状态卷、授权和事件。先证明笔记本断线不会结束远端任务，并证明远端 fs/terminal 不依赖本机。此阶段至少提供持久待审批、远程查询/回答、失效和离线安全等待；若首个实验暂不实现审批，必须使用明确禁止交互审批的测试 profile，遇到审批安全停止，并将审批场景标为未验收，不能自动批准或依赖桌面在线。

### P3：状态包和目标预检

新增 eb-handoff 与上传/校验接口。实现一致性快照、逻辑路径、哈希、数据边界、provider 导入预检和 Secret 引用。目标未获执行权前不得产生任务副作用。

### P4：执行权提交和故障处理

实现 SourceReleased/Committed/Resumed、epoch/CAS/幂等、启动意图和权威查询。围绕停止未确认、丢回复和重启做故障注入。

### P5：回滚、返迁与桌面体验

实现安全取消、未知结果展示、新事务返迁、远程审批完善与 artifact 读取；不得推迟 P2 所需的最小安全审批行为。迁移完成提示必须对应已验证的权威条件；不得把上传/容器启动当作完成。

### P6：集群与扩展

再增加 Kubernetes/多节点、节点故障隔离、多租户运营和加强隔离；租户身份及授权边界从 P2 即纳入设计和单租户实现。更多 Agent、Custom Model/tools、交互终端及独立库发布按实际验证逐步增加。

## 7. 后续审计证据清单

### 7.1 每次审计的基线

- [ ] 三份设计文档的实际内容/hash，以及本轮修改范围。
- [ ] EvoBuddy、EvoRemote 和共享库的完整 commits、工作区差异。
- [ ] 源/目标平台、镜像 digest、Agent/适配器和协议版本。
- [ ] 每项证据标注：设计、静态实现、测试结果、真实端到端验证。
- [ ] 测试命令、退出码、日志、快照/事件游标和运行身份。
- [ ] 不用“测试数增加”“上传字节数”代替完整内容一致性证据。

### 7.2 共享执行链

- [ ] 不同任务使用同一 Agent/同一工作区时不串会话、取消或权限。
- [ ] 桌面和 Runner 使用真实 Factory；stub 不被误报为成功。
- [ ] provider 内容事件、审计事件、审批选项正确转换，不丢失语义。
- [ ] 慢/断开的 UI 订阅者不终止执行，日志有可重放边界。
- [ ] 单任务取消、超时、退出未知和服务重启不错误释放资源。
- [ ] 进程树清理覆盖工具/子 Agent；Linux 常驻 spawner 和 Windows Job 行为有实际证据。
- [ ] 密钥不进入日志、manifest、命令行或版本库；权限按任务隔离。

### 7.3 包与执行权

- [ ] 文件内容树、删除记录与必要 provider 状态逐项核对哈希，不只看总数。
- [ ] 源快照变化、外部编辑器、链接替换和超额包有负例。
- [ ] 本机对象授权不被带到容器；旧 epoch/旧审批被拒绝。
- [ ] 未证实源静止或源退出时目标不得启动 writer。
- [ ] 重复 release/commit/start 不产生第二个执行实例。
- [ ] 提交后丢 ACK：权威状态仍 committed，本机不自动续跑。
- [ ] Controller/Runner 重启与目标节点失联不把 unknown 解释成 dead。
- [ ] 已提交不能普通 abort；返迁使用最新远端状态和新 epoch。
- [ ] 未知外部效果进入 NeedsReview，不自动重试。

### 7.4 用户可见完成条件

- [ ] 成功迁移后切断笔记本连接，远端任务、工具与文件写入仍继续。
- [ ] 明确区分原生续做、上下文接力、等待审批、失败和未知结果。
- [ ] “可以关机”的显示与 Controller owner/epoch、源停止证据和目标恢复确认一致。
- [ ] 修改桌面 UI 后启动开发版本，在真实浏览器或实际桌面运行环境验证正常路径与异常路径；无法验证时明确记录。

## 8. 当前审计状态

本次完成的是设计与静态代码/开放 issue 核对。EvoRemote 所有实施阶段与运行验证均未完成，清单保持未勾选；EvoBuddy 已有实现不等于远程迁移能力已经存在。

## 9. 上游 issue 与实现对照（2026-12-18）

依据当前 EvoBuddy `c99948aa8676c6be3bf37288944de0186c8698ac`、干净工作区和 GitHub 开放 issue/PR 的静态核对；issue 为产品要求或历史报告，不自动代表代码现状。未运行端到端实验。

| 上游事项 | 现状与对 EvoRemote 的约束 |
|---|---|
| [#55 独立运行内核](https://github.com/c2j/EvoBuddy/issues/55) | 三阶段均未完成验收。明确本地控制会话退出时取消；远程后台运行不在其范围。远端必须显式引入服务控制主体，并保持本地默认不变。Run/Task/Dispatch/Worker、未知状态冻结、共享写目录准入和范围审批沿用其契约，但远程 Task/execution/attempt 与内核 ID 的映射须设计，不能假设一一等价。 |
| [#42 ACP 会话续接](https://github.com/c2j/EvoBuddy/issues/42) | 开放；session/load/list 续接即使完成，也不自动证明跨主机检查点、工作区一致性或可导出账户状态。先做 P0 实验。 |
| [#44 进程树清理](https://github.com/c2j/EvoBuddy/issues/44) | 开放。桌面 Supervisor 有进程组/Job 机制，但 ACP 自持 Child；不能把 Supervisor 的能力当作 ACP 已接入，更不能仅以主进程退出证明所有写者停止。 |
| [#45 调度与 ACP 缺陷](https://github.com/c2j/EvoBuddy/issues/45) | 开放；涉及恢复丢失、后台取消、队列公平性、权限能力等。逐项复核当前源码及修复归属，不将 issue 的历史行号/结论视作当前实现。旧 `AllowPlan` 查找 allow 选项、否则取首项，不能用于远端新授权模型；见 [agent.rs:282](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/agent.rs#L282)。 |
| [#43 自定义 ACP 配置](https://github.com/c2j/EvoBuddy/issues/43) | 开放，但 issue 中“四个硬编码槽”的描述已滞后：当前 Agent 清单已数据驱动并支持 `agents.d`，见 [agents.rs:1](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/agents.rs#L1)。不据此断言其 Settings 验收已经完成。镜像只允许运行受审 profile，不直接信任本机任意命令配置。 |
| [#54 Artifact](https://github.com/c2j/EvoBuddy/issues/54) | 开放；文件发现、对象身份、阅读快照与预览授权归其范围。执行产物归属按 #55 对齐，远端 artifact 使用逻辑身份和版本映射，不能把本地对象授权复制过去或因报告路径自动授权。V3 完整版本导出仍属待办。 |
| [PR #59 Artifact V2](https://github.com/c2j/EvoBuddy/pull/59) | 核对时仍开放，声明结构化预览/变更审阅且仍有审核修复；不作为当前基线已合并或验收证据。 |

### 9.1 已核实的集成限制

- 桌面宿主安装 `AgentRouter` 而非 kernel；ACP 缓存按 Agent ID、每个 `AcpAgent` 持有一个 session/cancel 状态；cwd 改变时销毁并重建 session。见 [host.rs:45](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/host.rs#L45)、[router.rs:324](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/router.rs#L324)、[ACP:210](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/plugins/eb-plugin-acp-agent/src/lib.rs#L210)。P1 需要真实工厂、每执行实例隔离和桌面迁移，不能只复用类型。
- `AnswerSource` 默认实现可能忽略 permissions、workspace 和 turn context；ACP `fs/*` 与 `terminal/*` 在宿主处理，权限选项由 provider 返回。见 [API:292](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/lib.rs#L292)、[ACP:1070](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/plugins/eb-plugin-acp-agent/src/lib.rs#L1070)。远程能力声明应基于实际强制证据，保留多选项，不依赖默认空实现。
- 桌面 `tasks.json` 是白名单整文件写入，普通 `load()` 出错可返回空；这与 kernel 快照/事件分离，不是远程检查点或权威事务。见 [state.rs:33](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb/src/state.rs#L33)。内核 `state.json` 使用临时文件、sync 和 rename；事件文件 flush，两个文件没有可见的联合事务，不能据此声称跨掉电原子性。见 [store.rs:190](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/store.rs#L190)、[store.rs:251](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-kernel/src/store.rs#L251)。
- kernel 的本地 ID 和内容派生去重键不是网络认证凭据；当前状态是本机文件和内存数据结构，不直接满足跨租户身份、跨节点幂等、权威事务或灾备要求。远端需独立设计这些边界，不能把源码注释中的本地保证推广到生产集群。
- 文件注册表区分报告路径、规范目标和本地对象身份；其内容证据含非加密 FNV，且可能只覆盖读取前缀，不能直接作为完整交接包的抗碰撞摘要。见 [files.rs:11](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/files.rs#L11)、[files.rs:117](https://github.com/c2j/EvoBuddy/blob/c99948aa8676c6be3bf37288944de0186c8698ac/crates/eb-api/src/files.rs#L117)。

### 9.2 阶段门补充

P0 明确每个 issue 是前置修复、适配时修复还是不支持；P1 证明 #55 的本地控制会话语义未退化，生产服务控制主体单独验证。P2 起把单租户也纳入明确的租户/对象授权模型，并具备最小审批安全路径。P3/P4 前完成权威状态、存储事务与 outbox、控制面 incarnation、启动核对、源释放后 abort、密钥/敏感数据、文件快照和策略版本的设计；多节点、多租户运营和 SSO 可以延后实现，但不得以单用户全局 ID 或无限权限 token 固化协议。

2026-12-18 实验记录见 [P0 可携带性实验](04-p0-portability-experiment.md)：OpenCode 能力声明虽包含 `loadSession`，跨 cwd 加载被拒；P0 未通过。EvoBuddy 最新 worktree 中的 `eb-kernel`/ACP/CLI 守护测试通过，但 ACP Factory 仍声明不支持 session resume。新增 `eb-handoff` crate 的 manifest/hash/path 核心已在独立 EvoBuddy worktree 实现并有单元测试；它目前提供 manifest 校验、字节哈希核对，以及目录采集边界：拒绝符号链接和非常规文件，执行单文件与总量限制，并检测多次读取之间的变化。它仍不是归档写入器或安全解包器，不负责源端静止证明、解包、完整的文件系统 TOCTOU 防护、签名认证或完整迁移，不能标记 P3 完成。

`evoremote-protocol` 与 `evoremote-controller` 目前是单进程、单文件的骨架，用于固定协议约束，不是生产 Controller：

- 迁移按 `(tenant_id, migration_id)` 定位；其他租户的行与不存在的行返回相同结果，不提供跨租户存在性探测。
- portability gate 只依据 Controller 自有的 Agent profile 与已记录的验证结果判定；请求不携带证据。`loadSession=true` 只是必要条件，profile 还须开启 `resume_session`，并且每个可验证 gate 须针对同一 Agent ID、版本和目标镜像 digest 已记录。按 [P0 实验](04-p0-portability-experiment.md)，OpenCode 的 `resume_session` 仍为 false。
- 每次变更先在副本上计算，以临时文件、fsync、rename 持久化成功后才应用到内存；写失败时内存与磁盘均不变。状态字段私有，`commit`/`abort` 也走同一 `transition` 与转换表，被拒绝的转换同样写入审计。
- 文中 `state_version` 的 CAS 指乐观版本比较（compare-and-set），不是内容寻址存储。
- 幂等记录按租户隔离，在 gate 之前查重；指纹由 Controller 根据规范化请求体计算并逐字节比较，记录有保留期；同一 execution 同时只允许一个活动迁移。

这些仍是单机文件语义，不满足 9.1 所述的权威事务、跨节点幂等、outbox 或灾备要求，P4 不因此完成。
