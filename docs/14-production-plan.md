# EvoRemote 生产化规划书（MVP → 无人值守硬化 → 生产化扩展）

- 日期：2026-12-21（rev 3：同日按第二轮外部审核 2×P1+1×P2 修订单修订，全盘采纳；此后每轮修订保持 PR OPEN 呈 Owner 亲审，Owner 通过前不合并）。
- 状态：**只规划、不实施**。零产品代码改动；本文为 Owner 拍板用，已经对抗复审（rev 1：codex 10 条全部处置；rev 2：codex 6 条全部处置；rev 3 复审记录见 §10）。
- 基线：
  - EvoRemote：rev 1/2 基于含 docs/01–13 的 `main`（PR#1–#11，`c32efff`）；rev 1/2 本身已合入 main（PR#12=`f183ebb`、PR#13=`772f9a2`）。**rev 3 基于已合入 main 的 rev 2 提交 `b423386` 继续修订**，交付于在途分支 `c2j/production-plan`；开工决策前以届时 origin/main 为准复核引用。
  - EvoBuddy `origin/main`（`1a32245`，PR#114 合入），只读锚点仓（引用以 `origin/main` 树为准，含 `crates/eb-kernel/src/worktree.rs`）。
- 证据来源：EvoRemote docs/01–13（含 `experiments/p0/results/**` 归档）、EvoBuddy `crates/eb-handoff`（PR#62）、`crates/eb-kernel`（PR#81/#105/#110/#111/#112、issue #77）。所有引用均经实读，标注见正文与 §8。

---

## 0. 目标场景与 MVP 验收定义（Owner 原话，不可改写）

> 下班后运行在笔记本上的 EvoBuddy 被带回家，**一键**将任务转移到部署在服务器上的 EvoRemote，服务器利用夜间算力**继续长时间、无需交互**的任务；次日成果可回迁。MVP 完成标准 = 该场景端到端一次实跑留证（含笔记本中途离线）。

按原话拆为四个条件，**MVP（M1）必须一次端到端实跑同时留证 A/B/C/D，不得拆分弱化**：

| # | 条件 | 判定方式 |
|---|---|---|
| A | 笔记本上一键发起转移（无实验脚本手工步骤） | 桌面入口单次操作触发完整迁移事务 |
| B | 服务器在笔记本离线后继续执行真实任务 | 断电/断网笔记本后，服务器侧任务产出持续推进并有事件/审计留证 |
| C | 夜间无需人工交互 | 预授予范围内审批自动处置；范围外审批进入运行期 WaitingApproval 而非失败；**核心工作不得以整夜排队充当"继续执行"** |
| D | 次日成果回迁 | 反向交接把远端工作区/产物带回笔记本，冲突默认不覆盖（docs/01 §10.4） |

补充判定纪律（防验收弱化）：M1 实跑记录分两类——「迁移链路判定」（事务各阶段语义正确）与「真实任务执行判定」（B 条件的产出持续推进）。两者都通过才算 MVP 完成；前者通过、后者失败必须如实记为 MVP 未达成。

注意：按 docs/01 §6.6，「容器已启动/上传完成/Ready」不构成迁移完成；留证必须覆盖 Resumed 确认与离线续跑。

## 1. 现状基线（P0 门禁判定）

P0（Agent 可携带性）门禁**实际已满足**，证据链：

| 轮次 | 文档 | 关闭内容 |
|---|---|---|
| r1–r2 | docs/04、05 | 缺口 2–5（路径结构、依赖/秘密、容器、写者停止）实测 |
| r3–r4 | docs/06、07 | 缺口 1：导出/导入/持久性/同机跨目录成立；**L1 消息保真、L2 单轮、L3 多轮依赖成立；L4 工具/工作区状态连续性不成立** |
| r5 | docs/09（PR#6） | 容器 overlayfs/tmpfs 全量测试+5 对抗探针；确立「可信 flock 语义基线只认 mainline 内核真实 Linux 主机」 |
| r6 | docs/10（PR#7 后归档） | Mars 原生 ext4：全量 39 passed、10 轮并行稳定、跨主机 L1/L2/L3 成立、L4 不成立（124/124 路径引用零改写但源工作区移走后失效） |
| r7 | docs/11（PR#8） | **L4 关闭**：`session_portability.rs` 适配器上线——路径引用结构化改写+标注、导入安全（session id 冲突拒绝、subpath 越界拒绝）、工具产物携带（5/5 REBUILT，跨主机逐字节一致） |
| r8 | docs/12（PR#10） | Mars 主线回归 pass（71 passed/0 failed，宿主 rustc 1.97.1 / 容器 rustc 1.100.1 双版本全绿）+ overlay 三模式 + EvoBuddy #78 secrets 平台语义对照（Secret Service 实机） |
| r9 | docs/13（PR#11，EvoRemote#9） | F1 反向异常闭环：16 线程×400 轮风暴 anomalies=0，inode 复用窗口无双写者，变异阳性对照成立 |

**当前能力边界（必须如实进入规划前提）**：
1. L4 关闭仅覆盖「session 导出/导入 + 工具产物清单重建」；**不等于服务器端能真正起 ACP session 跑工具**（见缺口 3，最大空白）。
2. `crates/evoremote-controller` 是纯库：`Controller::open(path)` 本地目录锁 + 迁移状态机 + 审计，无任何网络监听/鉴权（实读 `crates/evoremote-controller/src/lib.rs:366-753`）。
3. `crates/evoremote-protocol` 有 wire 类型（`ControlRequest`/`MigrationPhase`/`EventEnvelope`/`ApprovalRequest`），但无传输层；`AuthenticatedPrincipal` 目前只含 `tenant_id` 等主体字段，**不含设备/Runner 身份凭证语义**（`RunnerId` 仅出现在 `ExecutionOwner`），身份模型需扩展而非"已预留即满足"（实读 `crates/evoremote-protocol/src/lib.rs:136-176`）。
4. EvoBuddy `eb-handoff`（PR#62）有 manifest 校验/规范编码/摘要/收集器/`verify_content`，**无归档写入器、无安全解包器**（实读 `crates/eb-handoff/src/lib.rs`，全文件 1281 行无 tar/archive 代码）。
5. 迁移目前靠实验驱动（docs/11 的 `examples/session_migrate.rs` + `experiments/p0/mars-r7*.sh`），无一键入口；**迁移前的源端静止（Quiescing）与一致性快照目前也是人工脚本保证**，无产品化组件。
6. EvoBuddy `eb-kernel` 的 ACP 能力现状：`eb-kernel/src/acp.rs` 明确 `resume_session: false`、fs/terminal client 方法 unsupported、每次 attempt 新 session（实读 origin/main `acp.rs:19,808`）；`session/load` 与 fs/terminal 工具宿主实现在 `eb-plugin-acp-agent` 层（docs/01 §2 证据 2/3）。这是缺口 3 的关键复用约束。

## 2. 六块缺口逐块规划

对 Coordinator 盘点的修正（附依据）：
- **修正 1（撤回原修正，改为接入缺口）**：「per-task worktree #110」的 PR 编号应为 **PR#81**（`feat(kernel): controlled per-task worktrees + worktree-first queue admission`）；且该资产**已交付**——`crates/eb-kernel/src/worktree.rs`（origin/main，FEAT#55 phase 3）：kernel 私有根 `<data_dir>/worktrees/`（0700）、每任务一个 worktree 绑定、终态回收、未合并改动保留并记录原因；`workdir.rs` 的「Phase 1 no worktrees」注释已被 phase 3 取代。**但 EvoRemote/容器/迁移路径尚未接入该资产**，它作为缺口 3/5 的复用输入，不是新缺口。
- **修正 2**：「审批中介 #110」实为 **PR#110 = ext-loader 宿主侧批准状态强制（#75 phase 2 P0）**：批准绑定 canonical capabilities + 流式 SHA-256 指纹、fail-closed、TOCTOU 闭合。它是**插件调用授权**资产，不是跨主机审批中介；跨主机审批中介在两仓均不存在，属净新增（见 §3 软缺口）。
- 「ScheduleService 试点 #105」「host.invoke 闸门 #111/#112」盘点无误（均已合并，实读 PR 标题与合并时间）。

### 缺口 1：EvoBuddy 侧「一键转移」入口 + 源端静止编排

- **现状**：docs/11 用 `examples/session_migrate.rs` 驱动 + 手工脚本；桌面无入口（docs/01 §2 证据 1：`AnswerSource` 无导出/导入检查点接口）；源端静止与快照一致性（docs/01 §5.3/§6.2）目前无产品化组件。
- **目标**：桌面任务面板对运行中任务提供「转移到服务器」单动作；点击后驱动完整六阶段事务（docs/01 §6），**其中 Quiescing/Exporting 必须由产品化的源端静止组件承担**：停止新派发、确认工具/子 Agent/后台写者停止、取一致性快照（写者静止后获取或可验证检测/重建），无法约束的外部写者（外部编辑器、MCP）→ 阻塞并如实呈现；满足 docs/01 §6.6 四条件后才提示「可以关机」。
- **实施要点**：桌面 UI → 源端静止/导出编排（复用 `session_portability` 适配器 + eb-handoff 打包）→ EvoRemote Client（协议层按 docs/02 §3 路由）；关机提示严格绑定 Controller 持久 commit + 目标 Resumed 确认。
- **验收门**：MVP 实跑中，从点击到「可关机」提示全程无手工脚本步骤；**活动写者探针**：静止期间存在活动子进程/外部写入时，迁移阻塞、不产出不一致包；断网后桌面不误报完成；重复点击产生单迁移事务（幂等键拒重，docs/02 §2.1）。
- **依赖**：缺口 2、4 先行（入口与静止编排是其上的集成层）。

### 缺口 2：服务器端 EvoRemote 守护进程（Controller 网络化 + 执行权事务产品化）

- **现状**：纯库。**澄清现有资产的真实边界**：`crates/evoremote-controller` 现有的是——本地目录锁（flock owner 语义，docs/08/13 闭环）、`transition()` 阶段推进（AGENTS.md 第 10 条）、幂等记录、审计事件、`create_handoff`/`record_verification` 门禁（实读 `lib.rs:366-753`）。它是**单进程库内的阶段推进骨架，不是网络化执行权事务**：无 owner/epoch 的跨请求持久化权威裁决入口、无 release/commit 证据校验入口、无网络命令面。因此 E2 的核心是**净新增执行权事务核心逻辑**，不是「复用现有状态机加个 HTTP 壳」——现有 `transition()` 语义只作为状态合法性判定的参考实现迁移，其骨架不得直接暴露为网络接口。
- **目标**：单机守护进程，两块交付：
  - **（前置核心）执行权事务产品化（净新增逻辑）**：
    1. 持久化权威记录：owner/epoch/目标 attempt/平台实例绑定/启动意图，在同一权威事务内原子保存（docs/01 §10.3「同一权威事务原子保存」）；persist-first，持久化失败回滚内存状态（AGENTS.md 第 9 条）。
    2. release/commit 的**证据校验入口**：source-release 绑定源 Runner 身份、旧 epoch、停止证据与 manifest 摘要；commit 绑定 Ready 凭据（migration + manifest hash + image digest + policy 版本，docs/02 §11.2）；凭据跨任务/跨 epoch/过期/重放拒绝；校验失败也落审计（AGENTS.md 第 13 条）。
    3. **接口面纪律**：网络层不得把通用「阶段推进」接口当作迁移命令暴露——外部命令面只有具名迁移操作（create/validate/source-release/commit/abort/查询），每个操作绑定完整身份、epoch 与 CAS 前提（docs/02 §2.1）；`transition()` 仅作为服务端内部状态合法性判定，不出现在任何网络 schema 中。
    4. **四类失败语义逐一覆盖并配回归**（AGENTS.md 第 3/4 条，测试语义不得弱化）：
       - commit/abort 并发竞争：权威存储互斥裁决（docs/02 §11.2），先到者持久生效，后到者明确拒绝并落审计；
       - 持久化失败：不假装成功、不暴露服务假象，内存状态回滚、进入显式阻塞（docs/01 §10.3 末条）；
       - 提交成功但回复丢失：客户端按 `GET migration` 权威状态裁决，不解除源 fence、不重放本地执行（docs/02 §4）；
       - 启动成功但确认丢失：按稳定 attempt ID/平台实例身份核对，状态未知先冻结，不新建 writer（docs/01 §10.3、docs/02 §11.2）。
  - **网络壳**：docs/02 §3 外部路由子集（v1 最小集：`capabilities`/`migrations` 创建/查询/上传分块/validate/source-release/commit/abort + `tasks/{id}`/`events` SSE + `approvals` 回答 + **`tasks/{id}/reverse-migrations`（E7-min/M1 反向交接入口，与正向同一命令面纪律）**）+ **Runner 控制通道（认证、绑定 Runner 身份与 epoch 的内部控制协议，docs/02 §1 最后一行）**，控制通道同样只暴露具名操作（启动意图核验/心跳/停止/事件回传），不得透传阶段推进。
- **实施要点**：
  - 外部传输 HTTPS+JSON + SSE（docs/02 §1）；Runner 控制通道定义为**可替换传输抽象**（首台单机部署可用环回 TLS 或 unix socket，但接口按网络协议设计，支持 Runner 进容器后平移）；**不与 Runner 同进程**（Runner 是每任务进程，见缺口 3）。
  - 鉴权：v1 单用户单设备令牌（设备配对一次性 token，docs/02 §9）；需扩展 `AuthenticatedPrincipal` 或并行引入设备/Runner 凭据类型——现类型只有 tenant 主体字段，不做未验证的"已预留"声明（见 §1 边界 3）；从首日起区分用户/设备与 Runner 身份。
  - 幂等键跨重启稳定（AGENTS.md 第 12 条）；拒绝也落审计（第 13 条）。
  - 上传分块按 docs/02 §6：绑定 manifest hash、每块 hash、幂等 complete、staging 不可执行。
- **验收门**：
  - 四类失败语义各有命名回归测试（并发 commit/abort、注入持久化失败、commit 丢回复、启动确认丢失），并以变异验证测试真实抓住缺陷（AGENTS.md 第 4/8 条先例，docs/13 阳性对照方法）；**owner 写入路径属锁高发区：并发压力回归（16 线程 × 高轮次持锁/释放轮换 + 变异阳性对照）纳入 E2 验收，遵循 AGENTS.md 第 6–8 条与 docs/13 探针形态**；
  - docs/02 §10 迁移事务相关审计用例 + §11.4 凭据跨任务/跨 epoch/过期/重放拒绝用例通过；
  - 接口面审计：网络 schema 中不存在通用阶段推进通道；
  - 守护进程 kill -9 重启后事务状态无损恢复。
- **依赖**：协议 wire 类型已备；与缺口 4 并行启动；是缺口 3（Runner epoch 启动门）的硬前置。

### 缺口 3：服务器端 Runner（**最大空白**）

- **现状**：不存在。docs/11 证明的是「状态包能在 Mars 上导入 OpenCode session 且 L2/L3/L4' 复述级成立」，但执行者是人肉脚本；且 EvoBuddy `eb-kernel::acp` 的 `AcpFactory` 现状是 `resume_session=false`、fs/terminal unsupported、每 attempt 新 session（§1 边界 6）——`session/load` 与工具宿主在 `eb-plugin-acp-agent` 层。
- **目标**：每任务 Runner 进程（容器内，独立于 Controller），职责：按 manifest+包导入恢复 → 恢复 OpenCode session（`session/load` 路径）→ 作为工具宿主执行 fs/terminal → 事件回传 → 运行期审批处置（§3）→ 产物与工作区可导出 → 接受反向交接的源端静止与导出。
- **实施要点**：
  - **E4 前置 spike（必做）**：裁定执行核心取自哪一层/如何桥接——候选为 eb-kernel 无头化（需补 `resume_session` 能力与 fs/terminal client 实现，或显式委托给 eb-plugin-acp-agent 层）vs 直接以 eb-plugin-acp-agent 会话层为 Runner 执行核；产出：所选层、需抽取的 API 清单、kernel capability 变更项、事件/审批打通方式、**冻结能力证明**（终端命令可等待/可终止、子进程树停止证据可得——M1 两层验收第②层的准入条件，同时是**缺口 5 opencode-v1 profile 准入的前置输入**，依赖边已在 §2 依赖总图标出）；spike 结论归档后方可全面开工 E4。
  - 恢复链复用 docs/11 已验证语义：路径结构化改写、subpath 越界拒绝、session id 冲突拒绝、产物 openat/O_NOFOLLOW+原子 rename。
  - epoch 启动门：Runner 只接受绑定当前 epoch + commit 启动意图的启动（docs/01 §6.5、docs/02 §11.2 attempt 绑定）；重复启动不产生第二个 writer。
  - **运行期任务状态独立于迁移 phase**：迁移状态机（`MigrationPhase`）在 `SourceReleased/Committed` 后不允许进入 `Blocked`（AGENTS.md 第 11 条、docs/02 §11.2）；运行期使用独立的 task/attempt 状态集（`Running/WaitingApproval/Blocked(运行期)/Stopping/Stopped`），其中 WaitingApproval ≠ 迁移 NeedsReview，二者转换表在实施前定稿。
  - L4 边界如实声明：导入恢复的是「消息 + 产物」，运行期新写文件在服务器工作区进行；不宣称进程现场迁移（docs/01 §1）。
- **验收门**：在服务器上无人工介入完成「导入包 → session 恢复 → 执行一个含文件写入与终端命令的任务步骤 → 产物 hash 与预期一致 → 事件流可回放」；kill Runner 后按 attempt 语义重启不产生双 writer；运行期状态转换表有回归覆盖（含 WaitingApproval 进入/退出）。
- **依赖**：缺口 4（包到达）、缺口 5（环境就绪）、缺口 2 的 Runner 控制通道。

### 缺口 4：交接包打包管线

- **现状**：eb-handoff（PR#62）缺归档写入器与安全解包器；docs/11 的包是脚本拼装目录；当前 manifest 只有文件集 + deleted_paths，**不覆盖 docs/01 §5.2 的完整状态包**。
- **目标**：`eb-handoff` 增补（在 EvoBuddy 侧演进，EvoRemote 消费）：
  - **v1 package schema 类目表（先定稿，导入按表裁决）**：对照 docs/01 §5.2 九类目，逐项给出 v1 处置、权威来源与缺失行为；导入时按本表校验，**缺「必需」类目 → 拒绝**（不静默降级，docs/02 §11.3），**「拒绝」类目出现 → 拒绝**：

    | 类目（docs/01 §5.2） | v1 处置 | 权威来源（生成方） | 缺失行为 |
    |---|---|---|---|
    | manifest | 必需 | eb-handoff 打包器（复用 `HandoffManifest`+扩展 schema_version） | 拒绝导入 |
    | task state（目标/约束/**计划/当前阶段/已完成与剩余工作**/最近用户指令） | 必需 | 桌面任务状态白名单导出（缺口 1 静止编排） | 拒绝导入 |
    | provider state（OpenCode 检查点切片） | 必需 | docs/11 适配器（`session_portability` 语义） | 拒绝导入 |
    | workspace（跟踪文件/**选择纳入的未跟踪文件**/未提交改动/删除记录/必要 Git 数据，含权限位与链接规则） | 必需 | 缺口 1 一致性快照（静止后获取） | 拒绝导入 |
    | policy（工具类白名单/路径范围/**资源限制**/网络出口边界，§3 语义） | 必需 | 桌面按任务策略导出，Controller validate 阶段核 digest | 拒绝导入 |
    | secret refs（引用，非值；**源端打包时生成引用条目，服务器侧按任务授权解析注入**——打包权威在源端、解析权威在服务器，两端职责分离） | 可选 | 引用条目：源端打包器；值：服务器 Secret 注入（docs/12 语义） | 缺失=无注入凭据，任务可能因凭据缺失进入 WaitingApproval/Blocked，属合法状态 |
    | artifacts（逻辑路径+hash+来源） | 可选 | docs/11 产物清单（openat/O_NOFOLLOW+原子 rename 重建） | 缺失=空产物集，合法 |
    | events（可恢复内容快照+事件游标，**含 tool_call 事件段**） | 必需（若源端存在工具调用历史；纯会话须显式声明空段并经打包器校验） | 源端事件流导出 | 拒绝导入（无显式空段声明时） |
    | PID/进程句柄/审批 responder/打开 socket/HOME 等 | 拒绝 | —（docs/01 §5.2 不纳入清单） | 出现即拒绝 |

    - **events 替代 tool ledger 的结构与一致性边界**：tool ledger（call ID/结果/退出状态/外部效果确认/**可重试判定**）v1 不打包，改由**必需**的 `tool_call` 事件段替代——结构上每个事件携带 `tool_call_id/tool_class/exit_status/effect_confirmed/retry_allowed` 字段（对齐 docs/02 §5 envelope）；`effect_confirmed=false` 的事件按 docs/01 §6.2 进入 NeedsReview 复核，`retry_allowed=false` 一律不自动重放。
    - **检查点一致性（checkpoint/barrier，不要求分布式原子提交）**：源端静止后必须建立**统一检查点屏障**——等待必要事件全部落盘 + provider 状态持久化完成，然后一次性绑定 workspace 快照、provider state 切片与**事件覆盖游标**；绑定以**capture_id（屏障标识）**落地：打包器生成唯一 capture_id，写入 barrier 记录（含三类目各自的哈希与事件覆盖区间 [from,to)）并进入 manifest 一致性字段，导入侧校验三者的 capture_id 一致且覆盖区间闭合，**可判定**；对应关系不可证明（capture_id 缺失/不一致/区间有缺口）时**阻塞或进 NeedsReview 复核**，**禁止仅凭各类目哈希各自通过就放行进入可执行恢复态**（docs/01 §5.3 快照静止覆盖区间、§10.3 不假定跨存储原子提交——barrier 是单写者静止前提下的顺序化点，不是分布式事务）。**验收探针（对应审核建议）**：故意延迟事件持久化或 provider 导出，构造「workspace/provider/events 三哈希全对、但检查点错位（capture_id 缺失或游标覆盖区间缺口）」的包——导入必须拒绝进入可执行恢复态并给出错位原因；该探针纳入缺口 4 验收门与缺口 1 一致性快照的同一探针族（静止→屏障→打包为同一顺序化流程）。
  - 写入器：manifest + 文件流 → 单一归档（建议 tar 无压缩或 zstd，显式格式版本）；manifest canonical digest 已有（`HandoffManifest::digest`）。
  - 安全解包器：解包前先读 manifest 并 `validate(limits)`；拒绝路径穿越、逃逸 symlink、设备文件（docs/01 §5.3 已列规则）；解包到 staging 用 openat/O_NOFOLLOW（沿用 docs/11 产物重建语义）防 TOCTOU。
- **验收门**：对抗用例通过——`../` 穿越、绝对路径、symlink 逃逸、大小写碰撞（扩展到解包层）、哈希不符、超额、**缺声明类目拒绝**；打包→解包→digest 复核往返一致；**一致性快照联动**：包生成必须来自缺口 1 的静止快照，含外部写者探测探针；**checkpoint/barrier 错位探针**（§2 缺口 4 一致性小节）：三哈希全对但 capture_id 缺失/不一致或游标覆盖区间有缺口的包必须拒绝进入可执行恢复态。
- **依赖**：接口先行——屏障/打包接口与缺口 1 的静止编排接口须先定稿（capture_id 语义属此接口契约）；实现上打包器可与缺口 1 并行，联调依赖缺口 1 交付。

### 缺口 5：环境契约部署

- **现状**：docs/12 记录 Mars 已具备 Docker 29.10.2、mainline 6.8 内核、ext4、gnome-keyring 实测（宿主 rustc 1.97.1、容器 rustc 1.100.1）；`evoremote-rust:bookworm` 镜像按 digest 固定先例（docs/09 §1）。但无面向任务镜像 profile 的产品化。
- **目标**：首个 image profile「opencode-v1」（docs/01 §4 契约）：按 digest 固定；记录 Agent/适配器/工具链版本、用户、locale、PATH、目录约定、能力清单（原生恢复=docs/11 语义、取消确认、并发上限）；镜像内不含用户代码/会话历史/HOME/凭据；容器策略按 docs/01 §4 建议（非 root、只读根、独立 workspace/state/tmp、no-new-privileges）。
- **实施要点**：MVP 单机单 profile；worktree 资产（PR#81）作为容器内每任务工作区的复用输入；凭据经服务器 Secret 引用注入（复用 EvoBuddy #78/#109 secrets 平台语义，docs/12 已做 Linux 实机对照）；预检「项目依赖/网络源/架构」按 docs/01 §4 做到「显式拒绝不支持的形态」，不自动安装。
- **验收门**：profile 清单文档化 + 镜像 digest 固定 + 容器以契约策略启动的冒烟检查；任务容器无 Docker socket/HOME 挂载/privileged。
- **依赖**：**E4 spike 的冻结能力实证（终端命令可等待/可终止、子进程树停止证据可得）是本 profile 准入的前置条件**——profile 准入评审须引用 spike 结论，缺失则不准入（§4 M1 第 4 项②）；其余无硬依赖；Runner（缺口 3）依赖其交付。

### 缺口 6：回迁路径

- **现状**：F1（docs/13）只证锁完整性方向（反向异常闭环）；反向迁移（服务器→笔记本）仅有协议占位 `POST /v1/tasks/{id}/reverse-migrations`（docs/02 §3）与设计（docs/01 §7「用户要求回到本机」行、§10.4 返迁对比）。
- **目标**：次日在笔记本一键发起反向交接：服务器端静止→导出最新远端工作区+session 状态→新 epoch（**不恢复旧本机快照**，docs/01 §7）→笔记本导入→冲突对比（本地基线/当前本地/最新远端），冲突经用户处理，默认不覆盖（docs/01 §10.4）。
- **实施要点**：复用同一打包管线与适配器（对称）；反向的 SourceReleased 在服务器侧由 Runner/守护进程出具停止证据；回迁完成前远端保持 owner。**E7-min 必含执行权回收链**（rev 3 P1-2）：源端（远端 Runner）停止证明 → 持久 fence（旧 epoch 永久拒写，不依赖在线状态）→ Controller 持久提交新 epoch → 旧 epoch 全部凭据/启动消息/写请求拒绝。
- **验收门**：MVP 实跑（条件 D）中：笔记本离线一夜后回迁成功，产物 hash 一致；本地新增未提交改动与回迁冲突时不被覆盖并提示。**旧 epoch fence 探针（E7-min/M1 必过）**：回迁提交后重放旧远端凭据、旧 epoch 启动消息、旧 epoch 写请求，均不得复活旧 writer（服务器侧拒绝并落审计）；模拟 commit 回复丢失场景下，旧远端不得自行解冻（按 docs/02 §4「commit 结果未知时继续冻结」）。**重启专属持久 fence 探针（E7-min/M1 必过，三形态无例外，对齐 P1-2）**：在回迁提交完成、持久 fence 落权威存储后，依次执行①守护进程 kill -9 重启、②Runner 进程重启、③**服务器重启**（Mars 为自控服务器，以可编排的容器级整机重启或 VM 快照恢复实现等效「控制面/Runner 全内存态丢失」；实施前在部署清单中写死所选重启编排方式），每次恢复后**重放回迁前的旧远端凭据、旧 epoch 启动消息与写请求**——全部拒绝且不复活旧 writer；证明 fence 持久性来自权威存储而非进程内存存活（旧 epoch 记录跨重启保留，与 docs/13 inode 复用/闩锁语义同族）；任一恢复形态下重放得逞即判失败；三形态任一无法执行（环境确实不支持等效重启编排）则 E7-min/M1 **显式 blocked**，写明阻塞条件与解锁路径，不得静默降级为两形态或跳过。**归 E7-hardening/M3**：更广故障组合（commit/abort 竞争 × 回迁、节点失联 × 回迁）、压力与多任务规模化——不再承担 fence 语义的首次验证。
- **依赖**：缺口 1–5 全部就绪；按 P2-5 拆两档——**E7-min**（对称管线+反向交接基本流+产物 hash 一致+本地改动不覆盖+**执行权回收链与旧 epoch fence 探针**）属 **M1 端到端实跑的组成部分**（Owner 原话把回迁纳入 MVP 完成标准，不得后置）；**E7-hardening**（故障组合扩展、压力与规模化）属 M3。

**依赖顺序总图（DAG，按修订单 P2-5 三段式，无环）**：

```text
正向迁移链 + Runner + 审批最小集 ─────────────────┐
  E1 缺口4 包管线(v1 类目表定稿→写入器/解包器) ─┬→ E2 缺口2 守护进程(执行权事务产品化[前置核心]+网络壳+Runner控制通道) ─┬→ E4 缺口3 Runner(spike→实现；**spike 冻结能力实证 ─→ E3 profile 准入**) ─┬→ E5 缺口1 一键入口+源端静止编排 ─┬→ M1 MVP 端到端实跑(A/B/C/D)
  E3 缺口5 环境契约 ───────────────────────────┴────────────────────────────────────────────────────────────┴──────────────────────────────────┤                                    │
  E6 软缺口 夜间审批最小集(policy 随包+预授予+排队，随 E4/E5 落地) ──────────────────────────────────────────────────────────────────────────┘                                    │
  E7-min 缺口6 回迁最小集(对称打包管线+反向交接基本流+执行权回收链与旧 epoch 撤销验证，依赖 E1–E5，M1 组成部分) ←─────────────────────────────────────────────────────────────────────────────────────────────────────────┘
M1 → M2 无人值守硬化(E6 硬化 + M2 前 gate：威胁模型/秘密注入范围/出口策略/镜像签名SBOM)
M1 → M2 → E7-hardening 缺口6 回迁硬化(冲突对比三方判定/故障组合/压力/规模化；**旧 epoch 撤销验证不在本档**——已前移 E7-min) → M3(生产化扩展)
```

- **E7 两档拆分（rev 3 修正旧 epoch fence 归属）**：**E7-min/M1 必须完整包含执行权回收语义**——源端停止证明 + 持久 fence + 新 epoch 提交 + **旧 epoch 写拒绝验证**；E7-hardening/M3 只做更广故障组合、压力与多任务扩展，**不承担任何首次实现的 fence 语义**。E7-min 进 M1（Owner 原话把回迁纳入 MVP）；E7-hardening 属 M3。两档依赖标注：E7-min 依赖 E1–E5；**E7-hardening 依赖 M2**（冲突对比硬化需要审批/策略语义与失败安全先经无人值守硬化稳定，不绕过 M2）。

## 3. 软缺口专章：夜间无人值守的审批语义

docs/01 §5.2 已把 policy 列入状态包、docs/02 §7 已定义审批 DTO 与「客户端离线时保持等待或按明确策略拒绝/过期，不自动批准」；两仓均未落地。三种语义的设计建议：

1. **policy 随包迁移（默认推荐，作为 v1 全量）**：打包时把任务的 ApprovalScope/策略（工具类白名单、路径范围、网络边界）写入包内 policy 类目，服务端导入后作为该 attempt 的权威策略；策略绑定版本号，收紧不可放宽（docs/02 §11.1）。已有批准不自动续用：迁移后按对象与范围**重新验证**、不扩大权限（docs/02 §7 第 6 条）。
2. **预授予（user-confirmed 提升项）**：用户在发起「夜间转移」时显式勾选「允许无人值守执行的工具类/路径范围」，形成 **pre-commit grant 对象**：绑定 `migration_id + policy digest + 过期时间`（发起时目标 attempt 尚不存在，故不在发起时绑定 attempt）；Controller 在 commit 事务中把 grant **兑换**为对目标 `attempt_id` 的绑定（grant 状态：issued→redeemed/expired/revoked），policy digest 进入 Ready/commit 凭据链（docs/02 §11.2 凭据绑定语义的延伸）；过期/撤销后未用授权自动失效并落审计。实现参照 EvoBuddy PR#110 的「批准绑定指纹 + fail-closed + 版本重审」形态，指纹对象从插件改为任务策略。
3. **排队（兜底）**：不在预授予范围内的审批请求进入持久队列并使任务进入**运行期** `WaitingApproval`（缺口 3 定义的独立 attempt 状态，非迁移 phase）；Runner 停止派发新副作用但保持可恢复；次日用户上线批量作答，答案校验当前 epoch/attempt/grant version（docs/02 §7）。

**校验与生效**：包内 policy 的来源校验 = Controller 在 validate 阶段核对 policy digest 与 manifest/上传会话绑定；运行中收紧由权威状态原子裁决，拒绝旧版本/旧 attempt 迟到答复（docs/02 §11.1）。

**安全红线**（沿用 AGENTS.md 与 docs/02）：不自动批准默认策略外的请求；拒绝也要落审计；多选项 provider 权限不得压缩成单一 allow/deny；审批 DTO 不含秘密。

**验收门**：预授予范围内审批 0 人工自动通过并有审计链；范围外审批任务进入 WaitingApproval 而非失败；grant 过期/撤销生效后旧授权被拒（可判定测试：issued→expired 兑换拒绝、revoked 后迟到作答拒绝）；策略版本收紧后运行中请求按权威状态裁决；**M1 的 C 条件不得以核心工作整夜排队为充分通过依据**（§0 判定纪律）。

## 4. 里程碑三层拆解

### M1 — MVP：一键转移端到端一次实跑留证（条件 A/B/C/D，含笔记本中途离线）

范围：E1 包管线 → E2 守护进程（含执行权事务产品化）→ E3 环境契约 → E4 Runner（含 spike）→ E5 一键入口+源端静止编排 → E6 夜间审批最小集（预授予+排队）→ E7-min 回迁最小集（对称管线）→ 一次真实夜间实跑：笔记本发起转移 → 服务器继续执行 → 笔记本关机离线 ≥2 小时 → 服务器侧真实任务产出持续推进 → 次日回迁。判定按 §0 两类记录纪律执行。

**M1 安全门禁（写死为选项 b：隔离实验声明）**：M1 显式声明为**隔离实验**，实跑在以下边界内进行，例外必须逐项注明，不得以未注明例外绕过：
- **测试数据**：任务只使用专用测试仓库/测试工作区，不携带生产代码与真实用户数据；
- **受限凭据**：provider key 与任何服务器注入凭据均为实验专用、低权限、可随时吊销，secret refs 只走服务器侧注入（docs/12 已实测的 Secret Service 语义），不打包值；
- **出口白名单**：任务容器/Runner 网络出口白名单（provider API + git 远端测试目标），其余默认拒绝，白名单在 profile 中显式记录；**白名单有效性在首次实跑前实测**——实跑前探针验证：白名单外出口（任意未列域名/端口）被实际拒绝并有拒绝记录，且**白名单域名的未授权端口/协议同样被拒**（host 在白名单 ≠ 全端口放行），「默认拒绝」不得只停留在 profile 声明；
- **实验授权**：实跑在 Owner 明确授权的时间窗口内、于 Mars 单机执行，实跑前重跑 docs/13 探针套件作环境准入。

**选择 b 的理由（基于锚点材料）**：docs/01 §10.2 要求「生产启用前定义威胁模型……隔离方案须实测而非只记录配置」、§10.5 要求数据治理与运维项在**生产发布前**另行确定——锚点文档本身把威胁模型/出口策略/镜像签名定位为生产门而非 PoC 门；MVP 目标（Owner 原话）是端到端一次实跑留证，而非生产发布。选 a 会把 M2 前置工作拉进 M1，拖慢留证且与 docs/01 的门位划分矛盾；选 b 与之一致。**代偿约束**：b 的隔离边界不豁免任何语义正确性验收（§0 两类判定、E2 四类失败语义、P2-3 五项服务控制会话验收全部照常）；选项 a 的四项（首个 profile 信任模型+秘密注入范围+网络出口策略+镜像来源固定）仍作为 **M2 前 gate**（见 §4 M2、R11），其中「镜像来源固定（digest）」在 M1 的 profile 冒烟中已先行满足（缺口 5 验收门）。

**M1 服务控制会话五项验收（P2-3，判定方式写死）**：
1. **commit 前目标无副作用**：注入探针——commit 凭据校验失败或 commit 未持久化时，目标 Runner 不存在任何任务副作用写操作（对照 docs/01 §6.1「目标只能准备环境」、§6.3「目标此时没有任务写权限」）；
2. **交接成功后桌面退出不取消远端**：实跑中交接达到 docs/01 §6.6 四条件后主动退出桌面进程，服务器侧任务持续推进 ≥30 分钟且无取消事件（对照 §3.1「桌面订阅者的连接生命周期不能持有远端执行生命周期」）；
3. **未交接任务守 #55 默认**：本地未交接任务在控制会话退出时仍触发取消请求（EvoBuddy #55 已确认默认，docs/01 §3.1 引用），回归验证不因远程模式代码路径改变本地行为；
4. **Controller 失效时 Runner 处置规则（两层验收，rev 3 P2-3）**：kill Controller 后可判定验收——
   - **① 准入保证（新副作用派发）**：Runner 在控制通道失联后 **10 秒内关闭新的副作用派发通道并进入冻结**（保持可恢复，不退出进程、不释放执行权、不自行按 heartbeat 过期另起 writer）；判定探针：**负载注入自失联时刻（t0）开始并持续跨越 10s 冻结边界**——验证 t0–t0+10s 区间内已受理请求的处置、边界后（t>t0+10s）新请求全部被拒且有拒绝记录；
   - **② 在途资源处置（已启动操作）**：冻结不得只统计新请求数，必须逐项定义在途资源的处置——**已启动终端命令**：按 profile 能力等待退出并收集退出状态，超时不可停止的命令及其外部效果进未知效果核查（docs/01 §1「运行中的外部命令应完成、被确认停止，或进入人工复核」）；**后台子进程**：进程树终止证据（沿用 docs/01 §6.2 停止证据语义），无法取得停止证据→未知效果核查；**Agent 已发起的文件与网络操作**：无法撤回的已发请求按 docs/01 §7 保持复核，不宣称已撤销；
   - **诚实声明纪律**：profile 无法证明实际写入已停止时，**不得宣称「副作用写零增量」**——降级为「新派发已冻结 + 在途效果待核查」并如实记录；对应地，**E4 spike 与 opencode-v1 profile 准入必须实证对应的冻结能力**（终端命令可等待/可终止、进程树停止证据可得），能力证明是 profile 准入条件，而非运行时统计新请求数即可；
   - 控制通道恢复后 Runner **先请求权威状态核对**，核对通过才继续，核对不可得或 epoch 不符 → 进入核查/等待，不恢复写入（docs/01 §3.2、§10.1「网络分区或状态未知时不授权新 writer」、§10.3 失效安全）。
5. **Controller 重启不因旧控制身份产生第二 writer**：重启后旧 incarnation 的控制身份/凭据被拒（docs/02 §11.2「控制面恢复须轮换/撤销旧 incarnation 的授权」），同一 attempt 只有一个受认可执行实例。

### M2 — 无人值守硬化

范围：审批队列持久化与次日批量作答完善、Runner 崩溃自恢复（attempt 语义）、夜间失败安全（磁盘满/断网不假装成功，docs/01 §10.3）、**M2 前 gate（即 P1-2 选项 a 的四项，自 M1 隔离实验转生产前必须闭合）**：docs/01 §10.2 威胁模型定稿 + 秘密注入范围核定 + 网络出口策略实测 + 镜像来源固定（签名/SBOM/漏洞门）——无人值守意味着夜间无人在环路内，此 gate 不可后置。

### M3 — 生产化扩展

范围：回迁冲突对比硬化与多任务并发、观测/告警/配额、profile 矩阵与升级回滚、docs/01 §10.5 数据治理与运维项。

## 5. 风险清单

| # | 类别 | 风险 | 依据 | 缓解 |
|---|---|---|---|---|
| R1 | 技术 | Runner 恢复后「继续长时间任务」与 L2/L3 复述级证据间的落差：会话连续 ≠ 长程执行质量 | docs/07 L1–L3 vs L4 历史 | MVP 实跑选择有明确验收产物的任务；不宣称执行质量无损；§0 两类判定防止链路通过冒充任务通过 |
| R2 | 技术 | OpenCode ACP 会话与服务器 cwd/HOME 结构差异导致恢复退化 | docs/04 同 session 跨 cwd 拒载；`eb-kernel::acp` 现状 resume_session=false | E4 spike 先裁定桥接层；恢复严格走 docs/11 适配器路径映射；镜像内目录约定进 profile |
| R3 | 安全 | 交接包含秘密（工作区/事件/工具输出可能带凭据） | docs/01 §10.5 | 打包前 secrets 扫描 + 用户确认；secret refs 不打包值；传输 TLS + 静态加密 |
| R4 | 安全 | 守护进程暴露面：localhost bridge 直接绑公网被禁 | docs/02 §9 | 首台部署仅内网/Tailscale 类隧道 + 设备 token；不做公网 0-trust 前的暴露 |
| R5 | 安全 | 双 writer：commit 后目标启动失败/重试造成第二实例 | docs/01 §10.3 | attempt 绑定平台实例身份；状态未知先冻结；沿用迁移状态机验收（AGENTS.md 第 8/10 条） |
| R6 | 运维 | 笔记本离线后审批无人应答导致任务整夜停摆 | docs/02 §7 离线策略 | §3 预授予+排队；WaitingApproval 是正常态不是失败；但 C 条件不以整夜排队充当通过（§0） |
| R7 | 运维 | 服务器磁盘/算力耗尽在无人时段静默失败 | docs/01 §10.3 | 预检配额 + 显式阻塞 + 次日可见的告警队列 |
| R8 | 技术 | flock/锁语义在部署机为非 mainline 内核（NAS/容器）失效 | docs/09 结论：linuxkit 不作数 | 首台部署固定 Mars（mainline 6.8、ext4，docs/10/12 已全绿）；部署前跑 docs/13 探针套件作为环境准入 |
| R9 | 技术 | provider 检查点格式漂移（OpenCode 升级破坏导入） | docs/02 §2 三版本分离 | profile 固定 opencode 版本；升级前重跑 docs/11 判定表 |
| R10 | 治理 | 外部效果（已发请求）不可撤销被误当已回滚 | docs/01 §7 | 未知效果保持复核；产品话术不承诺 exactly-once |
| R11 | 安全 | 无人值守任务代码的容器逃逸/网络出口/供应链（镜像投毒、依赖注入） | docs/01 §10.2 威胁模型要求 | M2 前 gate：威胁模型定稿、镜像签名+SBOM+漏洞扫描、出口策略实测；不可强制项显式标记不宣称已强制 |
| R12 | 技术 | 运行期状态与迁移 phase 混用导致非法转换（如 Committed 后进 Blocked） | AGENTS.md 第 11 条；`MigrationPhase` 语义 | 缺口 3 独立 attempt 状态集 + 转换表回归；任何转换走 transition() |

## 6. 体量估计（梯队制，每梯队一个可合并的交付单元）

| 梯队 | 范围 | 主要产出 | 规模直觉 |
|---|---|---|---|
| E1 | 缺口 4 包管线 | v1 package schema 定稿 + eb-handoff 归档写入器/安全解包器 + 对抗测试 | 小–中；契约参照 docs/01 §5.2 定稿是新增工作 |
| E2 | 缺口 2 守护进程 | **执行权事务产品化（净新增核心逻辑）** + 网络壳 + 鉴权扩展 + 上传通道 + Runner 控制通道协议 + 四类失败语义回归（变异验证）+ docs/02 §10/§11.4 子集回归 | 大；核心逻辑净新增，现有 `transition()` 仅作状态合法性参考迁移 |
| E3 | 缺口 5 环境契约 | opencode-v1 profile + 容器化冒烟 + secrets 注入 | 小–中 |
| E4 | 缺口 3 Runner | 前置 spike（层裁定）+ 无头执行核：恢复→session 恢复→工具宿主→事件/审批→epoch 启动门 + 运行期状态集 | **最大**；唯一净新增执行组件，且需跨 EvoBuddy 层裁定 |
| E5 | 缺口 1 一键入口 + 源端静止编排 + MVP 实跑 | 桌面编排 + Client + Quiescing/Exporting 产品化 + 端到端留证 | 中–大；集成、静止语义与留证为主 |
| E6 | 软缺口 夜间审批（M1 最小集→M2 硬化） | policy 随包 + pre-commit grant/兑换 + 审批队列 | 中 |
| E7-min / E7-hardening | 缺口 6 回迁两档 | E7-min：对称管线+反向交接基本流+产物 hash 一致+本地改动不覆盖+**执行权回收链（源端停止证明/持久 fence/新 epoch 提交/旧 epoch 写拒绝）**（M1 内）；E7-hardening：故障组合/压力/多任务扩展（M3，不承担 fence 首次验证） | min：中；hardening：中 |

关键路径：E1→E2（含执行权事务产品化）→E4（依赖 E1/E2/E3；**E4 spike 的冻结能力实证结论是 E3 profile 准入的前置输入**）→E5→M1；E6 与 E4/E5 并行但在 M1 前收口；E7-min 依赖 E1–E5（含旧 epoch 撤销验证），随 M1 实跑交付；E7-hardening 在 M2 之后（M3）。E3 可与 E2 并行。E4 建议预留最大不确定性余量，spike 在 E1 完成后即可用假包开始。

## 7. 首台部署目标建议：Mars

理由：
1. **唯一通过全量门禁的实机**：docs/10/12 在 Mars（Ubuntu 22.04、mainline 6.8 内核、原生 ext4）上全量测试 + i2 五探针 + 10 轮并行 + fs-semantics 全绿；docs/09 明确可信 flock 基线只认 mainline 内核真实 Linux 主机——锁完整性是执行权的根（R8）。
2. **P0 跨主机与 L4 证据都在它上面取得**：docs/11 的适配器跨主机复跑、docs/13 的 F1 风暴探针均以 Mars 为目标端，环境准入探针可直接复用。
3. **配套已就绪**：Docker 29.10.2（docs/12）、gnome-keyring secrets 实测（docs/12 A 线）、zai-coding provider 可达（docs/10 §2）。
4. **符合产品形态**：夜间场景要求常驻服务器，Mars 即该服务器的现成实例；MVP 不引入新基础设施变量。

## 8. 与既有文档/资产引用对照

| 引用 | 位置 |
|---|---|
| 六阶段事务/状态包/一致性/威胁模型 | EvoRemote docs/01 §5–7、§10.2、§10.5 |
| 协议路由/审批/上传/审计用例 | EvoRemote docs/02 §3、§6、§7、§10、§11.4 |
| crate 复用判断 | EvoRemote docs/03 §2 |
| P0 L1–L4 判定 | docs/06、07（同机）、docs/10（跨主机）、docs/11（L4 关闭） |
| 锁/owner 语义闭环 | docs/08（PR#5）、docs/13（PR#11） |
| Mars 环境与主线回归 | docs/10、12（宿主 rustc 1.97.1 / 容器 1.100.1） |
| eb-handoff manifest/校验/摘要 | EvoBuddy PR#62，`crates/eb-handoff/src/lib.rs` |
| controlled per-task worktrees（已交付资产） | EvoBuddy PR#81，`crates/eb-kernel/src/worktree.rs`（FEAT#55 phase 3）；目录准入 `workdir.rs` |
| 宿主侧批准强制（指纹+fail-closed） | EvoBuddy PR#110 |
| ScheduleService 试点 / host.invoke 闸门 | EvoBuddy PR#105 / #111、#112（issue #77 线） |
| secrets 平台语义 | EvoBuddy #78（PR#109），docs/12 A 线对照 |
| ACP kernel 层能力现状（resume_session=false 等） | EvoBuddy origin/main `crates/eb-kernel/src/acp.rs:19,808` |

## 9. LLM 用量如实披露

- 规划本体的模型工作：本规划书由 opencode worker 使用 zai-coding-plan `glm-5.3-flash` 生成与修订（阅读锚点材料 + 撰写 + 复审发现处置）；未做逐 token 计量，量级为一次规划会话的上下文与输出。
- 对抗复审：rev 2 复审顺位第一 gemini CLI 日配额耗尽（429，未执行推理）；顺位第二 codex CLI 执行两轮（首轮输出因 max_output_tokens 截断、作废未采用任何意见；第二轮紧凑输出完成，报告 tokens used ≈ 79,154，verdict=RequestChanges，6 条发现全部处置，见 §10 rev 2 记录）。rev 1 复审 codex 报告 tokens used ≈ 122,615。rev 3 复审由 codex 执行（gemini 仍 429），报告 tokens used ≈ 102,117，verdict=RequestChanges，8 条发现全部处置（见 §10 rev 3 记录）。
- 锚点材料中的历史实验模型用量已在原 docs 如实记录（docs/06：12 次调用计；docs/07：34 次调用计；均为 glm-5.3-flash，provider 返回 cost=0）；本轮规划**未新增**任何实验性模型调用。

## 10. 对抗复审记录

- 顺位 1 gemini：429 配额耗尽，未产出意见（如实记录，未跳过披露）。
- 顺位 2 codex（`codex exec --sandbox workspace-write`，实读仓库核验）：verdict=RequestChanges，10 条发现。处置：
  1. [blocking] MVP 定义被拆分弱化 → 已改：M1 必须一次实跑覆盖 A/B/C/D，并加两类判定纪律（§0、§4）。
  2. [blocking] WaitingApproval 错误映射迁移 phase → 已改：运行期独立 attempt 状态集 + 转换表要求（§2 缺口 3、R12）。
  3. [major] PR#81 worktree 资产判断错误（本地 checkout 陈旧致误读，`origin/main` 已核实 `worktree.rs` 存在）→ 已改：资产已交付、未接入（§2 修正 1、缺口 5、§8）。
  4. [major] Runner 复用层未裁定（kernel acp.rs resume_session=false）→ 已改：E4 前置 spike 为必做项（§2 缺口 3、§1 边界 6、R2）。
  5. [major] 源端静止/一致性快照无归属 → 已改：并入缺口 1 交付项与验收探针（§2 缺口 1、缺口 4 验收门）。
  6. [major] v1 包 schema 类目缺定义 → 已改：v1 支持/显式拒绝清单 + 缺类目拒绝验收（§2 缺口 4）。
  7. [major] 依赖 DAG 与进程边界矛盾（同进程 channel 等）→ 已改：重画 DAG、控制通道为可替换传输抽象、Runner 独立进程（§2 缺口 2/3、§6）。
  8. [major] night-grant 绑定 attempt 不可执行 → 已改：pre-commit grant 对象 + commit 兑换 + policy digest 入凭据链（§3）。
  9. [major] 验收可弱化 + 缺威胁模型/供应链 gate → 已改：两类判定 + C 不以排队充当 + M2 前 gate（§0、§4 M2、R11）。
  10. [minor] 引用口径（AuthenticatedPrincipal 字段、docs/02 §10/§11.4、docs/12 rustc 版本）→ 已逐一精确化（§1 边界 3、§2 缺口 2、§8）。

### rev 2（2026-12-21，外部审核 2×P1+3×P2 修订单，全盘采纳）

- P1-1 E2 范围重写：执行权事务产品化列为净新增核心逻辑前置交付（持久化五要素、release/commit 证据校验入口、禁止网络层暴露通用阶段推进接口、四类失败语义+变异验证回归）→ §2 缺口 2。
- P1-2 M1 安全门禁前移：写死为选项 b（隔离实验声明：测试数据/受限凭据/出口白名单/实验授权），理由基于 docs/01 §10.2/§10.5 的门位划分；选项 a 四项作为 M2 前 gate 保留；语义正确性验收不被隔离边界豁免 → §4 M1。
- P2-3 服务控制会话五项验收进 M1（commit 前无副作用/桌面退出不取消远端/未交接守 #55/Controller 失效处置/重启无第二 writer）→ §4 M1。
- P2-4 v1 包改类目表（必需/可选/拒绝 + 权威来源 + 缺失行为 + events 替代 tool ledger 的结构与一致性边界）→ §2 缺口 4。
- P2-5 DAG 三段式：正向迁移+Runner+审批最小集+E7-min→M1；M1→无人值守硬化→M2；M1→E7-hardening→M3；E7 拆两档标依赖 → §2 依赖总图、§6。
- 背书保留项未动：一次实跑 ABCD（§0）、E4 spike 裁定（§2 缺口 3）、预授予迁移前 grant+commit 绑 attempt（§3）。
- rev 2 独立对抗复审（r2-a）：顺位 gemini 仍 429（日配额耗尽，未执行推理）；顺位 codex exec（第 2 次，紧凑输出）verdict=RequestChanges，6 条发现，全部处置：
  1. §6 E2 行残留「复用现有状态机」口径 → 改为净新增执行权事务产品化（§6）。
  2. 包类目表缺 docs/01 §5.2 的计划/未跟踪文件/资源限制等字段 → 已逐类补全（§2 缺口 4）。
  3. events 可选却替代 tool ledger，效果确认/重试语义可能丢失 → events 改必需（含 tool_call 事件段，`effect_confirmed`/`retry_allowed` 字段，false 不重放、进复核）（§2 缺口 4）。
  4. secret refs 权威来源口径矛盾 → 改为源端生成引用条目（打包权威）+ 服务器解析注入（解析权威），职责分离（§2 缺口 4）。
  5. Controller 失效验收不可判定 → 写死判定：失联 10 秒内停止新副作用写并冻结、恢复后先核对权威状态、冻结期副作用写增量为 0 的采样探针（§4 M1 第 4 项）。
  6. E7-hardening 依赖绕过 M2 → 改为 M1→M2→E7-hardening→M3（§2 依赖总图、§6、缺口 6）。

### rev 3（2026-12-21，第二轮外部审核 2×P1+1×P2 修订单，全盘采纳）

- P1-1 检查点一致性：原「无跨类目原子一致性+各自哈希」表述重写为 checkpoint/barrier 语义——静止后统一屏障（事件落盘+provider 持久化+workspace/provider/事件覆盖游标绑定），对应关系不可证明即阻塞或复核，禁止仅凭各自哈希放行恢复；错位探针（三哈希全对但游标缺口 → 拒绝进入可执行恢复态）纳入缺口 4 验收门并与缺口 1 快照对齐（§2 缺口 4）。
- P1-2 旧 epoch fence 前移：E7-min/M1 必含源端停止证明+持久 fence+新 epoch 提交+旧 epoch 写拒绝验证；E7-hardening/M3 只做故障组合/压力/多任务扩展；探针：回迁后重放旧远端凭据/启动消息/写请求不得复活旧 writer，commit 回复丢失不得自行解冻旧远端（§2 依赖总图 E7 两档拆分、缺口 6）。
- P2-3 冻结两层验收：M1 第 4 项拆为①准入保证（10s 关闭新派发+持续负载探针）②在途资源处置（终端命令/后台子进程/文件与网络操作逐项定义暂停/停止/未知效果核查）；profile 不能证明实际写入停止不得宣称零增量；E4 spike 与 profile 准入须实证冻结能力（§4 M1 第 4 项、§2 缺口 3 spike）。
- 出口白名单实测前移：首次实跑前探针验证白名单外出口被实际拒绝（§4 M1 隔离实验声明）。
- 上轮已解决五项保持不动（E2 执行权事务、M1 隔离实验、类目表、回迁入 M1、DAG 三段式）。
- 流程纪律（Owner 明确）：本轮起 PR 修完不合并，保持 OPEN 呈 Owner 亲审，通过后才由 Coordinator 合并。
- rev 3 独立对抗复审：顺位 gemini 仍 429（日配额耗尽，未执行推理）；顺位 codex exec verdict=RequestChanges，8 条发现（1 blocking+5 major+2 minor），全部处置：
  1. [blocking] barrier 绑定不可判定 + 缺口 4 依赖矛盾 → 引入 capture_id（屏障标识写入 manifest、导入校验一致性与区间闭合）；缺口 4 依赖改为接口先行、实现并行（§2 缺口 4）。
  2. [major] §6 表残留「旧 epoch 吊销验证」归 hardening → 已改：执行权回收链整体归 E7-min 必过（§6）。
  3. [major] E2 v1 路由缺 reverse-migrations → 已补入 v1 最小集（E7-min 反向入口，同一命令面纪律）（§2 缺口 2）。
  4. [major] 持续负载未写死时序 → 已定：注入自失联 t0 起跨 10s 边界，验证区间内处置与边界后拒绝记录（§4 M1 第 4 项①）。
  5. [major] E2 owner 写入路径缺 flock 并发变异回归 → 已补 16 线程×高轮次+变异阳性对照，遵循 AGENTS.md 第 6–8 条（§2 缺口 2 验收门）。
  6. [major] 文头宣称 rev 3 复审记录「见下」但无记录 → 本条即复审记录（§10 rev 3）。
  7. [minor] 出口探针未覆盖白名单域名的未授权端口/协议 → 已补（§4 M1 隔离实验声明）。
  8. [minor] 基线口径陈旧（origin/main 已前移）→ 已更新为 rev 3 基于 `b423386`（已合入 main）继续修订的口径（文头基线）。

### rev 3.1（2026-12-21，独立复审 codex 新实例 RequestChanges：1×P1+2×P2）

- P1 旧 epoch 撤销验证残留矛盾：DAG 中 E7-hardening 括注仍含「远端旧 epoch 吊销验证」→ 已删并在 E7-min 括注与正文标明其归属 E7-min/M1；DAG、正文（E7 两档拆分）、验收门（缺口 6 旧 epoch fence 探针）三处已同步一致。
- P2-1 E4-spike→profile 准入依赖边缺失：DAG E4 节点标出「spike 冻结能力实证→E3 profile 准入」，§6 关键路径与缺口 5 依赖行同步（profile 准入评审须引用 spike 结论，缺失不准入）。
- P2-2 重启专属持久 fence 探针：缺口 6 验收门新增「重启专属持久 fence 探针（E7-min/M1 必过）」——守护进程 kill -9 重启/Runner 重启/服务器重启三形态后重放旧凭据/启动消息/写请求全部拒绝，证明 fence 持久性来自权威存储而非进程内存（对齐 P1-2 探针要求）。
- 本轮复审与处置记录即本节；增量复核/快速 r2 由 Coordinator 或独立复审者执行。

### rev 3.2（2026-12-21，r2 复核 RequestChanges：重启探针「条件允许时」与「必过」矛盾）

- 采用选项 1（三形态全部必过）：移除「（条件允许时）」措辞，服务器重启以 Mars 可编排的容器级整机重启或 VM 快照恢复实现等效全内存态丢失，重启编排方式在部署清单写死；同时保留显式阻塞兜底——环境确实不支持等效重启编排时 E7-min/M1 显式 blocked（写明阻塞条件与解锁路径），不得静默降级为两形态或跳过（§2 缺口 6 验收门）。
