# EvoRemote 生产化规划书（MVP → 无人值守 → 回迁）

- 日期：2026-12-21。
- 状态：**只规划、不实施**。零产品代码改动；本文为 Owner 拍板用，经对抗复审（gemini，复审意见见文末 §10）后提交。
- 基线：
  - EvoRemote `main` HEAD `c32efff`（PR#1–#11 全部合入；docs/01–13 + `crates/evoremote-protocol`、`crates/evoremote-controller`）。
  - EvoBuddy `origin/main` HEAD `1a32245`（PR#114 合入），只读锚点仓。
  - 两仓均为规划时 `git fetch` 后的 origin/main 最新。
- 证据来源：EvoRemote docs/01–13（含 `experiments/p0/results/**` 归档）、EvoBuddy `crates/eb-handoff`（PR#62）、`crates/eb-kernel`（PR#81/#105/#110/#111/#112、issue/PR#77）。所有引用均经实读，标注见正文。

---

## 0. 目标场景与 MVP 验收定义（Owner 原话，不可改写）

> 下班后运行在笔记本上的 EvoBuddy 被带回家，**一键**将任务转移到部署在服务器上的 EvoRemote，服务器利用夜间算力**继续长时间、无需交互**的任务；次日成果可回迁。MVP 完成标准 = 该场景端到端一次实跑留证（含笔记本中途离线）。

拆解为四个可判定条件：

| # | 条件 | 判定方式 |
|---|---|---|
| A | 笔记本上一键发起转移（无实验脚本手工步骤） | 桌面入口单次操作触发完整迁移事务 |
| B | 服务器在笔记本离线后继续执行真实任务 | 断电/断网笔记本后，服务器侧任务产出持续推进并有事件/审计留证 |
| C | 夜间无需人工交互 | 审批按预授予/排队策略自动处置，0 次人工介入（或明确排队次日处理，任务不阻塞失败） |
| D | 次日成果回迁 | 反向交接把远端工作区/产物带回笔记本，冲突默认不覆盖（docs/01 §10.4） |

注意：按 docs/01 §6.6，「容器已启动/上传完成/Ready」不构成迁移完成；MVP 留证必须覆盖 Resumed 确认与离线续跑。

## 1. 现状基线（P0 门禁判定）

P0（Agent 可携带性）门禁**实际已满足**，证据链：

| 轮次 | 文档 | 关闭内容 |
|---|---|---|
| r1–r2 | docs/04、05 | 缺口 2–5（路径结构、依赖/秘密、容器、写者停止）实测 |
| r3–r4 | docs/06、07 | 缺口 1：导出/导入/持久性/同机跨目录成立；**L1 消息保真、L2 单轮、L3 多轮依赖成立；L4 工具/工作区状态连续性不成立** |
| r5 | docs/09（PR#6） | 容器 overlayfs/tmpfs 全量测试+5 对抗探针；确立「可信 flock 语义基线只认 mainline 内核真实 Linux 主机」 |
| r6 | docs/10（PR#7 后归档） | Mars 原生 ext4：全量 39 passed、10 轮并行稳定、跨主机 L1/L2/L3 成立、L4 不成立（124/124 路径引用零改写但源工作区移走后失效） |
| r7 | docs/11（PR#8） | **L4 关闭**：`session_portability.rs` 适配器上线——路径引用结构化改写+标注、导入安全（session id 冲突拒绝、subpath 越界拒绝）、工具产物携带（5/5 REBUILT，跨主机逐字节一致） |
| r8 | docs/12（PR#10） | Mars 主线回归 pass（71 passed/0 failed）+ overlay 三模式 + EvoBuddy #78 secrets 平台语义对照（Secret Service 实机） |
| r9 | docs/13（PR#11，EvoRemote#9） | F1 反向异常闭环：16 线程×400 轮风暴 anomalies=0，inode 复用窗口无双写者，变异阳性对照成立 |

**当前能力边界（必须如实进入规划前提）**：
1. L4 关闭仅覆盖「session 导出/导入 + 工具产物清单重建」；**不等于服务器端能真正起 ACP session 跑工具**（见缺口 3，最大空白）。
2. `crates/evoremote-controller` 是纯库：`Controller::open(path)` 本地目录锁 + 迁移状态机 + 审计，无任何网络监听/鉴权（实读 `crates/evoremote-controller/src/lib.rs:366-753`）。
3. `crates/evoremote-protocol` 有 wire 类型（`ControlRequest`/`MigrationPhase`/`EventEnvelope`/`ApprovalRequest`/`AuthenticatedPrincipal`），但无传输层（实读 `crates/evoremote-protocol/src/lib.rs`）。
4. EvoBuddy `eb-handoff`（PR#62）有 manifest 校验/规范编码/摘要/收集器/`verify_content`，**无归档写入器、无安全解包器**（实读 `crates/eb-handoff/src/lib.rs`，全文件 1281 行无 tar/archive 代码）。
5. 转移目前靠实验驱动（docs/11 的 `examples/session_migrate.rs` + `experiments/p0/mars-r7*.sh`），无一键入口。

## 2. 六块缺口逐块规划

对 Coordinator 盘点的两处修正（附依据）：
- **修正 1**：「EvoBuddy 内核资产 per-task worktree #110」实为 **PR#81**（`feat(kernel): controlled per-task worktrees + worktree-first queue admission`，已合并）；且 `crates/eb-kernel/src/workdir.rs` 注释明确 Phase 1 **尚无 worktree**、以归一路径互斥准入为主。规划中把「服务器端每任务 worktree」当作 PR#81 语义的延伸目标，不当作已交付资产。
- **修正 2**：「审批中介 #110」实为 **PR#110 = ext-loader 宿主侧批准状态强制（#75 phase 2 P0）**：批准绑定 canonical capabilities + 流式 SHA-256 指纹、fail-closed、TOCTOU 闭合。它是**插件调用授权**资产，不是跨主机审批中介；跨主机审批中介在两仓均不存在，属净新增（见 §3 软缺口）。
- 「ScheduleService 试点 #105」「host.invoke 闸门 #111/#112」盘点无误（均已合并，实读 PR 标题与合并时间）。

### 缺口 1：EvoBuddy 侧「一键转移」入口

- **现状**：docs/11 用 `examples/session_migrate.rs` 驱动 + 手工脚本；桌面无入口（docs/01 §2 证据 1：`AnswerSource` 无导出/导入检查点接口）。
- **目标**：桌面任务面板对运行中任务提供「转移到服务器」单动作；点击后驱动完整六阶段事务（docs/01 §6），完成前禁用重复触发；满足 docs/01 §6.6 四条件后才提示「可以关机」。
- **实施要点**：桌面 UI → 本地导出编排（复用 `session_portability` 适配器 + eb-handoff 打包）→ EvoRemote Client（协议层按 docs/02 §3 路由）；关机提示严格绑定 Controller 持久 commit + 目标 Resumed 确认。
- **验收门**：MVP 实跑中，从点击到「可关机」提示全程无手工脚本步骤；断网后桌面不误报完成；重复点击产生单迁移事务（幂等键拒重，docs/02 §2.1）。
- **依赖**：缺口 2、4 先行（入口是编排壳）。

### 缺口 2：服务器端 EvoRemote 守护进程（Controller 网络化）

- **现状**：纯库；迁移状态机经 AGENTS.md 第 10 条已收敛到 `transition()`；flock/owner 语义经 docs/08、13 闭环。无监听、无鉴权、无上传通道。
- **目标**：单机守护进程，实现 docs/02 §3 外部路由子集（v1 最小集：`capabilities`/`migrations` 创建/查询/上传分块/validate/source-release/commit/abort + `tasks/{id}`/`events` SSE + `approvals` 回答）+ 内部 Runner 控制通道。
- **实施要点**：
  - 传输选型建议 HTTPS+JSON（外部）+ SSE（事件），与 docs/02 §1 一致；Runner 内部通道可用同一进程内 channel 起步（首台单机部署，Runner 与 Controller 同宿主，IPC 先于网络）。
  - 鉴权：v1 单用户单设备令牌（设备配对一次性 token，docs/02 §9），从首日起区分用户/设备与 Runner 身份；`AuthenticatedPrincipal` wire 类型已预留。
  - 持久化沿用 Controller 事务语义（persist-first，AGENTS.md 第 9 条）；幂等键跨重启稳定（第 12 条）；拒绝也落审计（第 13 条）。
  - 上传分块按 docs/02 §6：绑定 manifest hash、每块 hash、幂等 complete、staging 不可执行。
- **验收门**：docs/02 §10 审计用例中与迁移事务相关的 6 条通过（重复创建/commit 丢回复/abort 并发/旧 epoch 拒绝/SSE 断线重放/凭据重放拒绝）；守护进程 kill -9 重启后事务状态无损恢复（对应现有迁移状态机回归）。
- **依赖**：协议 wire 类型已备；与缺口 4 并行。

### 缺口 3：服务器端 Runner（**最大空白**）

- **现状**：不存在。docs/11 证明的是「状态包能在 Mars 上导入 OpenCode session 且 L2/L3/L4' 复述级成立」，但没有任何常驻组件承担「起 ACP session、跑工具、上报事件、执行审批策略」。Mars r7/r9 的执行者是人肉脚本。
- **目标**：每任务 Runner 进程（容器内），职责：按 manifest+包导入恢复 → 起 OpenCode（首期唯一 Agent，docs/01 §1 首期限制）ACP session 并 `session/load` → 作为工具宿主执行 fs/terminal → 事件回传 → 审批等待/策略处置 → 产物与工作区可导出。
- **实施要点**：
  - 执行核心复用：docs/03 §2 判定 ACP 插件核心高度可复用、eb-kernel 直接复用优先；Runner = eb-kernel/ACP 会话层的无头宿主，不是新状态机。
  - 恢复链必须复用 docs/11 已验证语义：路径结构化改写、subpath 越界拒绝、session id 冲突拒绝、产物 openat/O_NOFOLLOW+原子 rename。
  - epoch 启动门：Runner 只接受绑定当前 epoch + commit 启动意图的启动（docs/01 §6.5、docs/02 §11.2 attempt 绑定）；重复启动不产生第二个 writer。
  - L4 边界如实声明：导入恢复的是「消息 + 产物」，运行期新写文件在服务器工作区进行；不宣称进程现场迁移（docs/01 §1）。
- **验收门**：在服务器上无人工介入完成「导入包 → ACP session 恢复 → 执行一个含文件写入与终端命令的任务步骤 → 产物 hash 与预期一致 → 事件流可回放」；kill Runner 后按 attempt 语义重启不产生双 writer。
- **依赖**：缺口 4（包到达）、缺口 5（环境就绪）。

### 缺口 4：交接包打包管线

- **现状**：eb-handoff（PR#62）缺归档写入器与安全解包器；docs/11 的包是脚本拼装目录。
- **目标**：`eb-handoff` 增补（在 EvoBuddy 侧演进，EvoRemote 消费）：
  - 写入器：manifest + 文件流 → 单一归档（建议 tar 无压缩或 zstd，显式格式版本）；manifest canonical digest 已有（`HandoffManifest::digest`）。
  - 安全解包器：解包前先读 manifest 并 `validate(limits)`；拒绝路径穿越、逃逸 symlink、设备文件（docs/01 §5.3 已列规则）；解包到 staging 用 openat/O_NOFOLLOW（沿用 docs/11 产物重建语义）防 TOCTOU。
  - 策略字段与 secret refs 扩展：当前 manifest 只有文件集；按 docs/01 §5.2 需增 policy、tool ledger、secret refs（引用非值）类目——v1 可先落 policy + secret refs，tool ledger 以事件流替代。
- **验收门**：对抗用例通过——`../` 穿越、绝对路径、symlink 逃逸、大小写碰撞（`HandoffManifest` 已有 portable-case-colliding 检测，扩展到解包层）、哈希不符、超额；打包→解包→digest 复核往返一致。
- **依赖**：无（可与缺口 2 并行，最先做）。

### 缺口 5：环境契约部署

- **现状**：docs/12 记录 Mars 已具备 Docker 29.10.2、rustc 1.100、mainline 6.8 内核、ext4、gnome-keyring 实测；`evoremote-rust:bookworm` 镜像按 digest 固定先例（docs/09 §1）。但无面向任务镜像 profile 的产品化。
- **目标**：首个 image profile「opencode-v1」（docs/01 §4 契约）：按 digest 固定；记录 Agent/适配器/工具链版本、用户、locale、PATH、目录约定、能力清单（原生恢复=docs/11 语义、取消确认、并发上限）；镜像内不含用户代码/会话历史/HOME/凭据；容器策略按 docs/01 §4 建议（非 root、只读根、独立 workspace/state/tmp、no-new-privileges）。
- **实施要点**：MVP 单机单 profile；凭据经服务器 Secret 引用注入（复用 EvoBuddy #78/#109 secrets 平台语义，docs/12 已做 Linux 实机对照）；预检「项目依赖/网络源/架构」按 docs/01 §4 做到「显式拒绝不支持的形态」即可，不必自动安装。
- **验收门**：profile 清单文档化 + 镜像 digest 固定 + 容器以契约策略启动的冒烟检查；任务容器无 Docker socket/HOME 挂载/privileged。
- **依赖**：无硬依赖；Runner（缺口 3）依赖其交付。

### 缺口 6：回迁路径

- **现状**：F1（docs/13）只证锁完整性方向（反向异常闭环）；反向迁移（服务器→笔记本）仅有协议占位 `POST /v1/tasks/{id}/reverse-migrations`（docs/02 §3）与设计（docs/01 §7「用户要求回到本机」行、§10.4 返迁对比）。
- **目标**：次日在笔记本一键发起反向交接：服务器端静止→导出最新远端工作区+session 状态→新 epoch（**不恢复旧本机快照**，docs/01 §7）→笔记本导入→冲突对比（本地基线/当前本地/最新远端），冲突经用户处理，默认不覆盖（docs/01 §10.4）。
- **实施要点**：复用同一打包管线与适配器（对称）；反向的 SourceReleased 在服务器侧由 Runner/守护进程出具停止证据；回迁完成前远端保持 owner。
- **验收门**：MVP+ 场景中：笔记本离线一夜后回迁成功，产物 hash 一致；本地新增未提交改动与回迁冲突时不被覆盖并提示；回迁后远端旧 epoch 不再可写。
- **依赖**：缺口 1–5 全部就绪；排在 MVP 之后（MVP 场景原文只要求「成果可回迁」为方向性，实跑留证门槛在端到端转移+离线续跑；回迁实跑列入第二里程碑亦可由 Owner 裁量——建议 MVP 实跑即含回迁，因打包管线对称成本低）。

**依赖顺序总图**：

```text
4 包管线 ─┬→ 2 守护进程 ─┬→ 1 一键入口 ─→ MVP 端到端实跑（条件 A/B）
5 环境契约 ─┴→ 3 Runner ────┘
                                    ├→ 软缺口 夜间审批语义 ─→ 无人值守化（条件 C）
                                    └→ 6 回迁 ─→ 回迁里程碑（条件 D）
```

## 3. 软缺口专章：夜间无人值守的审批语义

docs/01 §5.2 已把 policy 列入状态包、docs/02 §7 已定义审批 DTO 与「客户端离线时保持等待或按明确策略拒绝/过期，不自动批准」；两仓均未落地。夜间场景三种语义的设计建议：

1. **policy 随包迁移（默认推荐，作为 v1 全量）**：打包时把任务的 ApprovalScope/策略（工具类白名单、路径范围、网络边界）写入包内 policy 类目，服务端导入后作为该 attempt 的权威策略；策略绑定版本号，收紧不可放宽（docs/02 §11.1）。已有批准不自动续用：迁移后按对象与范围**重新验证**、不扩大权限（docs/02 §7 第 6 条）。
2. **预授予（user-confirmed 提升项）**：用户在发起「夜间转移」时显式勾选「允许无人值守执行的工具类/路径范围」，形成一次性 night-grant，绑定 migration_id + attempt + 过期时间；过期后未用完的授权自动失效并落审计。实现上可参照 EvoBuddy PR#110 的「批准绑定指纹 + fail-closed + 版本重审」形态，把指纹对象从插件改为任务策略。
3. **排队（兜底）**：不在预授予范围内的审批请求进入持久队列并使任务进入明确的 `WaitingApproval` 状态（复用 evoremote-protocol `ApprovalRequest` + 迁移状态机的 Blocked/NeedsReview 语义）；Runner 停止派发新副作用但保持可恢复；次日用户上线批量作答，答案校验当前 epoch/attempt/grant version（docs/02 §7）。

**安全红线**（沿用 AGENTS.md 与 docs/02）：不自动批准默认策略外的请求；拒绝也要落审计；多选项 provider 权限不得压缩成单一 allow/deny；审批 DTO 不含秘密。

**验收门**：预授予范围内审批 0 人工自动通过并有审计链；范围外审批任务进入 WaitingApproval 而非失败；过期 grant 生效后旧授权被拒；策略版本收紧后运行中请求按权威状态裁决。

## 4. 里程碑三层拆解

### M1 — MVP：一键转移端到端实跑（条件 A/B）

范围：缺口 4 → 2 → 5 → 3 → 1；一次真实夜间实跑留证：笔记本发起转移 → 服务器继续执行 → 笔记本关机离线 ≥2 小时 → 服务器侧持续产出（事件/审计/文件证据）。允许任务在超出能力处进入 WaitingApproval/Blocked（如实呈现，不算失败，但必须留证状态语义正确）。

### M2 — 无人值守化（条件 C）

范围：§3 软缺口全量（policy 随包 + 预授予 + 排队）、审批队列持久化与次日批量作答、Runner 崩溃自恢复（attempt 语义）、夜间任务失败安全（磁盘满/断网不假装成功，docs/01 §10.3）。

### M3 — 回迁路径（条件 D）

范围：缺口 6；反向交接端到端实跑留证 + 冲突不覆盖验证；远端旧 epoch 吊销验证。

## 5. 风险清单

| # | 类别 | 风险 | 依据 | 缓解 |
|---|---|---|---|---|
| R1 | 技术 | Runner 恢复后「继续长时间任务」与 L2/L3 复述级证据间的落差：会话连续 ≠ 长程执行质量 | docs/07 L1–L3 vs L4 历史 | MVP 实跑选择有明确验收产物的任务；不宣称执行质量无损 |
| R2 | 技术 | OpenCode ACP 会话与服务器 cwd/HOME 结构差异导致恢复退化 | docs/04 同 session 跨 cwd 拒载 | 恢复严格走 docs/11 适配器路径映射；镜像内目录约定进 profile |
| R3 | 安全 | 交接包含秘密（工作区/事件/工具输出可能带凭据） | docs/01 §10.5 | 打包前 secrets 扫描 + 用户确认；secret refs 不打包值；传输 TLS + 静态加密 |
| R4 | 安全 | 守护进程暴露面：localhost bridge 直接绑公网被禁 | docs/02 §9 | 首台部署仅内网/Tailscale 类隧道 + 设备 token；不做公网 0-trust 前的暴露 |
| R5 | 安全 | 双 writer：commit 后目标启动失败/重试造成第二实例 | docs/01 §10.3 | attempt 绑定平台实例身份；状态未知先冻结；沿用迁移状态机验收（AGENTS.md 第 8/10 条） |
| R6 | 运维 | 笔记本离线后审批无人应答导致任务整夜停摆 | docs/02 §7 离线策略 | §3 排队 + 预授予；WaitingApproval 是正常态不是失败 |
| R7 | 运维 | 服务器磁盘/算力耗尽在无人时段静默失败 | docs/01 §10.3 | 预检配额 + 显式阻塞 + 告警通道（能推送到次日可见的队列） |
| R8 | 技术 | flock/锁语义在部署机为非 mainline 内核（NAS/容器）失效 | docs/09 §结论：linuxkit 不作数 | 首台部署固定 Mars（mainline 6.8、ext4，docs/10/12 已全绿）；部署前跑 docs/13 探针套件作为环境准入 |
| R9 | 技术 | provider 检查点格式漂移（OpenCode 升级破坏导入） | docs/02 §2 三版本分离 | profile 固定 opencode 版本；升级前重跑 docs/11 判定表 |
| R10 | 治理 | 外部效果（已发请求）不可撤销被误当已回滚 | docs/01 §7 | 未知效果保持复核；产品话术不承诺 exactly-once |

## 6. 体量估计（梯队制，每梯队一个可合并的交付单元）

| 梯队 | 范围 | 主要产出 | 规模直觉 |
|---|---|---|---|
| E1 | 缺口 4 包管线 | eb-handoff 归档写入器+安全解包器+对抗测试 | 最小；契约已定（PR#62 基础上） |
| E2 | 缺口 2 守护进程 | evoremote-controller 网络壳（axum 类）+ 鉴权 + 上传通道 + docs/02 §10 子集回归 | 中；复用现有状态机 |
| E3 | 缺口 5 环境契约 | opencode-v1 profile + 容器化冒烟 + secrets 注入 | 小–中 |
| E4 | 缺口 3 Runner | 无头宿主：恢复→ACP session→工具宿主→事件/审批→epoch 启动门 | **最大**；唯一净新增执行组件 |
| E5 | 缺口 1 一键入口 + MVP 实跑 | 桌面编排 + Client + 端到端留证 | 中；集成与留证为主 |
| E6 | 软缺口 夜间审批 | policy 随包 + night-grant + 审批队列 | 中 |
| E7 | 缺口 6 回迁 | 反向交接 + 冲突对比 + 实跑留证 | 中 |

关键路径：E1→E2→E4→E5（E3 可与 E2 并行，E4 依赖 E1/E3）。E4 建议预留最大不确定性余量并先行技术 spike（在 E1 完成后即可用假包开始）。

## 7. 首台部署目标建议：Mars

理由：
1. **唯一通过全量门禁的实机**：docs/10/12 在 Mars（Ubuntu 22.04、mainline 6.8 内核、原生 ext4）上全量测试 + i2 五探针 + 10 轮并行 + fs-semantics 全绿；docs/09 明确可信 flock 基线只认 mainline 内核真实 Linux 主机——锁完整性是执行权的根（R8）。
2. **P0 跨主机与 L4 证据都在它上面取得**：docs/11 的适配器跨主机复跑、docs/13 的 F1 风暴探针均以 Mars 为目标端，环境准入探针可直接复用。
3. **配套已就绪**：Docker 29.10.2（docs/12）、gnome-keyring secrets 实测（docs/12 A 线）、zai-coding provider 可达（docs/10 §2）。
4. **符合产品形态**：夜间场景要求常驻服务器，Mars 即该服务器的现成实例；MVP 不引入新基础设施变量。

## 8. 与既有文档/资产引用对照

| 引用 | 位置 |
|---|---|
| 六阶段事务/状态包/一致性 | EvoRemote docs/01 §5–7、§10 |
| 协议路由/审批/上传/审计用例 | EvoRemote docs/02 §3、§6、§7、§10 |
| crate 复用判断 | EvoRemote docs/03 §2 |
| P0 L1–L4 判定 | docs/06、07（同机）、docs/10（跨主机）、docs/11（L4 关闭） |
| 锁/owner 语义闭环 | docs/08（PR#5）、docs/13（PR#11） |
| Mars 环境与主线回归 | docs/10、12 |
| eb-handoff manifest/校验/摘要 | EvoBuddy PR#62，`crates/eb-handoff/src/lib.rs` |
| worktree 准入（Phase 1 无 worktree） | EvoBuddy PR#81，`crates/eb-kernel/src/workdir.rs` |
| 宿主侧批准强制（指纹+fail-closed） | EvoBuddy PR#110 |
| ScheduleService 试点 / host.invoke 闸门 | EvoBuddy PR#105 / #111、#112（issue #77 线） |
| secrets 平台语义 | EvoBuddy #78（PR#109），docs/12 A 线对照 |

## 9. LLM 用量如实披露

- 规划本体的模型工作：本规划书由 opencode worker 使用 zai-coding-plan `glm-5.3-flash` 生成（阅读锚点材料 + 撰写）；未做逐 token 计量，量级为一次规划会话的上下文与输出。
- 锚点材料中的历史实验模型用量已在原 docs 如实记录（docs/06：12 次调用计；docs/07：34 次调用计；均为 glm-5.3-flash，provider 返回 cost=0）；本轮规划**未新增**任何实验性模型调用。
- 对抗复审由 gemini CLI 执行（见 §10），其内部模型用量未逐 token 计量，单轮复审。

## 10. 对抗复审记录

- 复审方：gemini（顺位第一；实施为 opencode，复审 agent 已错开）。
- 复审输入：本文全文 + 关键锚点文件清单。
- verdict 与处置：见 PR 描述与复审归档；RequestChanges 项已修复后方可请求 Owner 拍板。
