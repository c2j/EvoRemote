# EvoRemote M1 审批语义章（E6 夜间无人值守审批设计）

- 日期：2026-12-24（**rev 7：20-r7（Owner 亲审）RequestChanges 文档补正；含 20-r1/20-r2/20-r3/20-r3-recheck/20-r4/20-r5/20-r6 修订**）
- 状态：**设计文档（rev 7 定稿）**。rev 7 当时仅为设计、零产品代码改动；当前 M1 实跑分支已按本设计在 Controller 侧实施审批/租约/grant 语义并通过回归与变异验证，实施交付、证据与诚实边界（Runner toolhost 尚未接线、默认 profile fail-closed）见 [docs/19](19-m1-run-report.md)。文中每条与既有设计不同的地方标注「新增」或「变更」并给出依据。修订范围见 §10「待 Owner 追认清单」、§11「20-r1 修订对照」、§12「20-r2 修订对照」、§13「20-r3 修订对照」、§14「20-r3-recheck 修订对照」、§15「20-r4 修订对照」与 §16「20-r6 修订对照（含 rev 7 F4 文档补记）」；rev 6 曾修订文档与 `experiments/m1/egress-whitelist/probe_egress.py` 探针及其 `whitelist.m1-isolated.json` 配置文案/摘要，rev 7 仅补正 docs/17 与 docs/18（不改探针/配置），不宣告任何产品实现（当前分支实施见 docs/19）。
- 基线：`origin/main` `1eef50d`（含 docs/14 rev 3.2 `fb392f5`、docs/15 E2 Controller、docs/16 E3 Runner）。本轮继续与 docs/14 rev 3.2 的 **M1 隔离实验选项 b** 保持一致，不放宽任何语义正确性验收。
- 20-r1 复审结论：Blocking×3（运行期撤销/执行 TOCTOU、resolver 集合等值审计、不可信 JSON 有界）、Major×3 与 Minor #7–#10 已在本 rev 2 与 docs/18 rev 2 逐项修订（对照见 §11）；本轮**不宣称**与 EvoBuddy #111 的进程内 `APPROVAL_GATE` 等价，见 §4.6。
- 20-r2 复审结论：2 个 Blocking 已在本修订闭合——①明确 active 租约的 **settle 例外**（用租约不可变 `fence_token` 报告结果并排空屏障，撤销后 `begin`/新授权仍拒绝；20-r3 起删除冗余的 `begun_fence_token`，见 §4.6），更新 G1/G2/G5 并发变异回归（见 §4.6、§8）；②`probe_egress.py` 在提供 `--evidence-file` 时强制要求 `--raw-evidence-file` 且校验哈希（详见 docs/18）。非阻塞项（`--print-digest` 结构化校验、attestation 时间界、摘录哈希无法自证切片）同步修订（见 §12、docs/18）。
- 20-r3-recheck 复审结论（verdict RequestChanges）：残留 Blocking-3、pin 贯穿、PR 描述、证据工作流时序与两个 minor 均在本 rev 4 逐项修复——硬编码不可裁剪基线（E3 DNS allowlist 协议计数 + A1a/A1b/A2/A3、D1–D19 逐 ID/目标规格）；所有带 pin 语义命令（含 `--self-test`/`--print-script-hash`）失配/格式错误退出 64；两阶段工作流（`--probe-only` 先探头保存窗口、probe 后 attest、`--evaluate-report` 评估，单次模式拒绝）；`_is_safe_token` 方括号仅允许 IPv6；`deny_udp_dns` socket 创建失败归 inconclusive；PR#20 描述刷新并保持 OPEN 待 Owner 追认；分支推送状态与远端引用不在文档写死（动态查询 `git ls-remote`/`gh pr view`）。逐项见 §14、docs/18。
- 20-r4 复核结论（verdict RequestChanges；2 Blocking + 1 Minor）：①Blocking B1 `--evaluate-report` 接受伪造/陈旧 probe-phase 报告（1970 窗口 1000..2000 + 匹配证据仍 PASS）→ rev 5 将 probe-phase 报告原始字节 SHA-256 绑定进证据 `delivery.probe_phase_report_sha256`（schema v3）并与 `--evaluate-report` 传入报告文件实际哈希核对，报告窗口相对评估时 `now_ms` 强制最小年代/非未来/最大年龄 1 小时/最长时长 1 小时，`generated_at_utc` 必须落在 probe 窗口内，case 结果字段与配置用例集合/kind 精确匹配（拒未知/多余/缺失/畸形）；②Blocking B2 allowlist 可加 E4 `evil.example:443` 仍过校验（即使 pin 匹配）→ rev 5 在代码内精确钉死 allowlist 三条目集合 `REQUIRED_ALLOWLIST_SPECS`（E1/E2/E3 精确 ID、host、port、protocol、direction、TLS minimum；条目数不等于 3 或出现额外/改写条目即退出 64），不依赖 pin；③Minor M1 PR 描述与 docs 含陈旧 push/引用状态表述 → 刷新 PR 描述与 docs/17、docs/18，且不再写死具体远端提交/推送状态（改为动态查询）。逐项见 §15、docs/18。
- 20-r6 复核（Owner 亲审，RequestChanges；五项 F1–F5：F1 Blocking + F2/F3/F4 Major + F5 Minor）：rev 6 实施/处置 F1、F2、F3、F5；F4 在 rev 6 对账中漏记，rev 7 按 20-r7 仅以文档补正——①F1 选定方案 **(b) 阶段 2 活体环境重观测绑定**（阶段 2 重新读取 `/etc/resolv.conf`、代理环境变量、hostname、platform/python，与保存 probe-phase 报告的 `environment{hostname,platform,python,system_nameservers,proxy_env_present}` 逐项比对，不匹配或 live 代理环境变量非空退出 64；live resolvers/hostname 进入 resolver/collector_host 审计；选型理由与剩余信任边界见 docs/18 §0/§2.3/§3.2）；②F2 修正 whitelist E3 `purpose` 与代码精确基线一致并重算 `policy_digest`/`config_sha256`，docs/18 §5.3 明确实际 resolver 不同须改代码基线/摘要/pin/脚本哈希并重审；③F3 移除 docs 中写死的远端提交/推送状态等易变表述，改为动态查询；④F4 `PROBE_PHASE_MAX_AGE_MS=3600000`（1 小时）评估窗口过期后阶段 2 退出 64，docs/18 §4.3 明确必须在 Owner 授权时间窗口内重跑阶段 1 + 阶段 2；⑤F5 在脚本与 `--self-test` docstring/help 声明合成全绿对仅内部一致性回归、不是真实性/真探针校验；PR#20 保持 OPEN 待 Owner 亲审，不自行合并。逐项见 §16、docs/18。
- 20-r3 复审结论（9 项：Blocking×3、Major×3、Minor×3）：全盘采纳。①证据绑定 `policy_digest`/`config_sha256` 与真实时钟窗口（`probe_window ± 300000 ms`、`attested_at <= now + 300000 ms`），删除 7 天相对自证窗口；②所有 deny 探针输出 `rejected_reason`/`inconclusive`，DNS 解析失败/超时/无路由等不确定结果判 FAIL 而非合规，docs/18 对全部 deny 探针如实披露；③DNS allowlist 仅限 loopback/RFC1918/ULA IP 字面量，校验器强制 D1–D19 最小 kind 覆盖（`REQUIRED_*_KIND_COUNTS`），新增 `--expect-policy-digest`/`--expect-config-sha256` 钉死基线；④`collector_host` 主机名规范化比较并说明非自证机制；⑤`summary_denied_count_delta` 改为必需顶层键；⑥删除 `begun_fence_token`，统一为不可变 `lease.fence_token`（`begin` 校验相等故与 begin 时 fence by construction 等价）；⑦更新 PR#20 描述；⑧`_is_safe_token` 增加 IP/主机名形状校验（拒绝 `0.0.0.0`、`::`、`..` 等）；⑨`script_sha256` 读失败抛 `ScriptHashError` 并 fail-closed（报告不可出现 null 哈希 PASS）。逐项见 §13、docs/18。
- 只读锚点：
  - EvoRemote `docs/14-production-plan.md` §3（审批语义既有设计）、§4 M1 安全门禁（选项 b 隔离实验）与 §0 C 条件判定纪律；`docs/02-protocol.md` §7、§11.1/§11.2；`docs/01-architecture-and-handoff.md` §5.2、§6。
  - EvoBuddy `origin/main` #110（`d19e4b9`，merge `b52e444`）、#111（`82c35e6`，merge `1325559`）、#112（`39eb2a9`，merge `925d85a`）。
  - EvoPlugin-Spec `origin/main` PR#9（merge `4887b0b`，`spec/plugin-protocol.md` §6.5/§6.7）、PR#10（merge `d433185`，`registry/host-invoke-methods.json`）。

> **锚点核对（如实标注）**：任务简报把「docs/01 §5.2」称为夜间无人值守审批语义设计。实读 `origin/main` 的 `docs/01-architecture-and-handoff.md`，§5.2 是「状态包内容」，其中 `policy` 行规定「工具、路径、网络、资源限制，以及需重新确认的审批范围」，并不含完整审批流程；审批语义正文在 `docs/14` §3 与 `docs/02` §7。本文按实读锚点编写，不把 §5.2 未写的内容归给它。

---

## 0. 范围与结论摘要

本文是 E6（软缺口：夜间审批最小集）在 **M1** 的可审阅设计，覆盖：

1. 迁移包内审批策略（policy 随包）的表达与校验；
2. pre-commit grant 的签发与 commit 事务内兑换（绑定目标 attempt）；
3. 无人值守时审批请求的持久排队兜底；
4. grant / 审批的过期、撤销、策略收紧裁决矩阵（state→reason 确定性映射，对齐 EvoBuddy #111 闸门枚举）；
5. 与 EvoPlugin-Spec #2 RPC 授权面（PR#9 §6.7 / PR#10）的边界。

**修订对账（rev 7 更新）**：20-r6 复核共五项 F1–F5（F1 Blocking、F2/F3/F4 Major、F5 Minor）；F1/F2/F3/F5 由 rev 6 实施，F4 原在 rev 6 对账中漏记，rev 7 按 20-r7 M1 仅以文档补记：`PROBE_PHASE_MAX_AGE_MS=3600000`（1 小时）过期后阶段 2 退出 64，必须在 Owner 授权时间窗口内重跑阶段 1 + 阶段 2（不能仅重跑阶段 2 或复用旧报告），详见 §16 与 docs/18 §4.3。

**核心设计选择**（与 docs/14 §3 一致，仅补充可执行细节）：

- **默认不自动批准**。自动通过只来自 owner 显式确认、绑定迁移包策略摘要、并在 commit 事务内兑换为 attempt 绑定的 pre-commit grant；且只允许选择 provider 的 `allow_once` 选项（新增：不得自动选 `allow_always`）。
- **范围外 = 排队，不等于失败**，但排队必须发生在策略声明的允许范围内；策略未声明的工具类/路径/网络直接拒绝（fail-closed）。
- **权威裁决在 Controller + 运行期执行租约（「新增」，20-r1 Blocking #1）**。Runner 不自行用本地缓存决定自动批准；每个工具权限请求先持久化到 Controller，由 Controller 原子检查当前 epoch/attempt/policy/grant，再返回裁决。**仅靠执行前复核不足**：Controller 为每次工具副作用签发单调 `fence_token` 的执行租约，Runner 必须在外部副作用开始前通过 `lease.begin` 与 Controller 权威状态做一次原子排序（`issued→active`），才开始副作用；撤销/收紧/过期与 `begin` 在同一权威存储中串行化，先撤销则 `begin` 拒绝、副作用不开始；先 `begin` 则在途租约作为 outstanding decision 由撤销屏障等待结算或转未知效果复核（撤销推进 `current_fence` 后，该 `active` 租约仍以其不可变 `lease.fence_token` 结算并排空屏障；该值在 `begin` 成功时等于当时 `current_fence`，故与 begin 时 fence by construction 一致；`begin`/新授权仍拒），不宣称撤回已发生的外部副作用。详见 §4.6；**不再宣称与 #111 进程内 `APPROVAL_GATE` 等价**。
- **过期/撤销/收紧对「下一次」请求、「在途未开始副作用」与「迟到」作答生效**；对已开始的副作用不声称撤回（对齐 docs/01 §7 未知效果）。若 profile 无法在工具副作用前提供 `lease.begin` 门，则不得启用自动授权（fail-closed 排队/拒绝），不得以 Runner 本地复核降级冒充 TOCTOU 闭合。
- **provider 权限 kind 精确集合（「明确」，20-r1 Major #6）**：自动路径只接受已知 kind `{allow_once, allow_always, reject_once, reject_always}`，且仅当唯一 `allow_once` 存在时自动选它；未知/缺失 kind、多个 `allow_once`、仅 `allow_always`/reject 类均不自动批准并进入排队（§4.4/§5.2）。

---

## 1. 锚点现状与既有实现差距

| 层 | 既有实现（实读） | 与本文设计的关系 |
|---|---|---|
| 协议线类型 | `ApprovalRequest` / `ApprovalScope{tool_class, logical_path_prefix}` / `ApprovalOption{option_id, label}`（`crates/evoremote-protocol/src/lib.rs:376-400`；现有 option **无 provider kind 字段**）；`CreateApprovalBody` / `AnswerApprovalBody`（`src/e2.rs:239-258`） | 保留既有字段；「变更」`ApprovalOption` 增补 provider 原始 `kind`（字符串，不经 `deny_unknown_fields` 丢弃未知值；自动路径仅认精确 `allow_once`，其它值不作 allow 推断，见 §4.4/§5.2）；「新增」policy 摘要/版本与 grant 绑定；审批 DTO 仍不含秘密 |
| 包 `policy` 类目 | `PolicyCategory{authority, digest, policy_version, requested_host_invoke}`（`src/e2.rs:307-312`）；`validate_package` 校验 authority、`sha256` 格式与 `requested_host_invoke` 的 PR#10 注册表闸门（`crates/evoremote-controller/src/package.rs:317-333,415-440`）；`validate` 另校验 `policy_version` 与迁移事务相等（`execution.rs:2211-2228`） | **缺口**：当前 `digest` 只是格式校验，包内没有策略正文，无法在服务端重建权威策略。本文「新增」`approval_policy` 正文 + 规范编码摘要重算；只校验格式不足 |
| Controller 审批 | `create_approval` 仅接受当前 owner `RunnerPrincipal` 且迁移处于 `Committed`/`Resumed`；只创建 `pending` 记录并落事件/审计；重复 `approval_id` 返回冲突 `approval_exists`；`answer_approval` 校验 `already_answered` / `expired` / `stale_epoch` / `stale_attempt` / `stale_grant_version` / `unknown_option`，拒绝也落审计（`crates/evoremote-controller/src/execution.rs:3529-3720`） | 保留既有原因串、阶段前提与优先落审计；「新增」revoked、policy 摘要/版本不匹配、current authorization version 校验、自动裁决、持久队列与 grant 兑换；「变更」同内容重复 `approval_id` 幂等重放返回原记录、不同内容冲突拒绝（见 §4.4/§6） |
| Ready/commit 凭据 | `ReadyCredential` 绑定 `policy_version`（`src/e2.rs:84-98`），commit 先校验迁移阶段/幂等/Ready 凭据版本与绑定（`execution.rs:2638-2710,2844-2922`） | `ReadyCredential` 在 validate 时签发，仅「变更」增加 `policy_digest`（此时尚无 grant）；commit 记录与目标 attempt「变更」绑定 `grant_id/grant_version`（docs/02 §11.2 凭据绑定语义延伸，见 §4.3） |
| Runner 运行期 | `RuntimeState{Running,WaitingApproval,Blocked,Stopping,Stopped}` 与严格转换表（`crates/evoremote-runner/src/runtime.rs`）；`PermissionMode::{FailClosed,AutoApprove,Deny}` 仅本地模式，`AutoApprove` 当前选第一个带非空 `optionId` 的 allow kind（`allow_once` 或 `allow_always`），遇到未知 kind 即不选并拒绝（`toolhost.rs:731-807`） | `WaitingApproval` 仅作为运行期状态通路；「变更」AutoApprove 不得替身 pre-grant：自动选择须由 Controller 裁决且只能选唯一显式 `allow_once`；自动批准还需执行租约 `begin`（§4.6）；未知 kind 不自动批准 |
| EvoBuddy #110/#111/#112 | #110：批准绑定 capabilities+execution+content_hash 指纹，fail-closed，版本重审，拒绝事件+持久兜底记录；#111：`ApprovalState{Approved,Pending,Revoked,Invalid,Unavailable}` 与 `RejectionReason{Disabled,Undeclared,NotApproved,Revoked,FingerprintChanged,IntegrityUnavailable}`，六步闸门；**其 `APPROVAL_GATE` 在单进程内跨 host-handler 执行持有（`eb-plugin-ext-loader/src/lib.rs:1139-1145`，`82c35e6` 复审 `:1224-1245`）**；#112：`mutation=true` 4 条仅保留未开放 | **仅复用形态与枚举命名**，不复用插件对象/存储（见 §7）。grant/审批 gate 的 state→reason 枚举与 #111 对齐（§5）；**跨进程/容器不宣称 #111 等价 TOCTOU**，改以 §4.6 执行租约 + fencing + begin/revoke 原子排序闭合；执行租约实现属净新增（§1 差距表见下） |
| 执行租约 / TOCTOU | **既有实现无此机制**：Runner 只在应用前有本地状态核对，无 Controller 签发 lease/fence、无 begin/revoke 原子排序、无 outstanding-decision 屏障 | **新增**（「变更」核心）：§4.6 定义 Controller 签发 `ExecutionLease` + 单调 `fence_token` + `issued→active→settled` 状态表 + 撤销屏障；M1 实现需并发回归（16×1200 变异验证）与 profile fail-closed 准入；无此能力不得宣称 TOCTOU 闭合 |

EvoBuddy #110/#111/#112 的另外两处实现事实（用作对齐依据，不改动它们）：

- #111 闸门顺序：禁用 → 帧形状 → 登记表/Since → capability 声明归属 → 批准状态/指纹/内容复核 → 执行；第 1/4/5 步授权拒绝才推送 `plugin.call_rejected` 并写兜底记录（`host_invoke.rs`）。
- #112/PR#10 四条 `mutation=true` 均为 `candidate_not_open`；PR#10 precondition P2/P3/P5/P6 为 `open`、P4 为 `open_parallel_worker`（均未关闭；`registry/host-invoke-methods.json`）。

---

## 2. 术语与不变量

| 术语 | 含义 |
|---|---|
| `MigrationPhase` | 迁移事务阶段，既有的 11 态；**不新增审批态** |
| `RuntimeState` | attempt 运行期状态；`WaitingApproval` 只在这里出现，退出路径 `WaitingApproval → Running/Blocked/Stopping` |
| `policy_version` / `policy_digest` | 迁移包内审批策略版本号与规范编码 SHA-256；版本单调、收紧不可放宽 |
| `grant_version` | 一次迁移授权代际（单调递增）；策略版本变更、grant 被撤销/替换时递增；审批请求与作答都必须匹配当前代际 |
| `pre-commit grant` | owner 在 commit 前显式签发的无人值守授权对象；绑定 `tenant_id + migration_id + policy_version + policy_digest + scope + expires_at`，commit 时兑换并绑定目标 `attempt_id` 与 `execution_epoch` |
| `approval request` | 某次 attempt 内一次工具权限请求的去重持久记录；携带 `approval_id/task/attempt/epoch/grant_version/scope/options/expires_at` |
| `execution lease` | Controller 为**单次**工具副作用签发的短期单次执行租约；绑定 attempt/epoch/approval/grant/lease scope/option_id/option 指纹/expires_at 与**不可变** `fence_token`（签发时的 attempt fence 快照；`begin` 成功要求其等于当时 `current_fence`）；仅 `active` 状态允许 Runner 开始外部副作用（§4.6） |
| `fence_token` / `execution_fence` | attempt 级单调递增围栏代际；每次策略/grant/审批撤销、收紧、过期、attempt/epoch 变更递增；租约签发、`begin`、新授权裁决与事件均携带并校验当前 fence，旧 fence 被拒绝（`fence_mismatch`）。租约上的 `fence_token` 签发后不可变。**唯一 settle 例外**：`active` 租约用其不可变 `lease.fence_token` 调 `settle` 报告 `applied/not_applied/unknown` 并释放撤销屏障；由于 `begin` 成功时要求 `lease.fence_token == current_fence`，该值**恒等于 begin 时 fence**（不再另设 `begun_fence_token` 字段）；例外不重新授权、不可再 `begin`/签发新租约（§4.6） |
| `outstanding decision` | 已 `begin`（`lease.active`）但尚未 `settle` 的在途决定；撤销/收紧/过期不得对其已开始副作用声称撤回，撤销屏障必须等待其结算或超时转未知效果复核 |
| `policy ceiling` | 服务器侧组织/项目/任务策略上限；包内策略只能等于或收紧它，不能放宽（docs/02 §11.1） |

**不变量**（每条配 §8 可判定验收）：

1. **单一权威**：Controller 持久状态是审批/ grant 的唯一权威；Runner 不根据缓存或本地 `AutoApprove` 绕过 Controller 裁决。
2. **先持久化后生效**（persist-first）：grant 签发/兑换/撤销、审批创建/裁决都以候选状态克隆 + 原子提交落盘后才生效；持久化失败回滚内存且不产生副作用（AGENTS.md 第 9 条）。
3. **一切转换走显式状态表**：grant 与审批记录的状态转换集中定义、拒绝也落审计（AGENTS.md 第 10、13 条）。
4. **不自动批准默认策略外请求**；已批准不自动续用；策略收紧/撤销对下一次请求与迟到作答立即生效。
5. **多选项保真**：provider 的权限选项集合与 `option_id` 原样保存在审批记录中；不得把多选项压成单一 allow/deny；自动路径只映射到显式 `allow_once`。
5a. **provider-kind 精确集合**（20-r1 Major #6）：选项 `kind` 原样保存为字符串，已知集合固定为 `{allow_once, allow_always, reject_once, reject_always}`；`allow_once` 必须唯一；未知/缺失 kind、多个 `allow_once`、仅 `allow_always`/reject 类均不自动批准并进入排队（并落审计），reject/no-op 选项不得使多选项请求变得含义不明或误选。
6. **审批 DTO 不含秘密**：`description` 是脱敏的可读描述，不含命令参数中的 secret、环境变量值或文件内容；只允许引用非敏感标识。
7. **C 条件纪律**：核心工作整夜排队不构成「夜间无需人工交互」通过依据（docs/14 §0、§3 验收门）。
8. **执行租约与撤销排序（「新增」，20-r1 Blocking #1）**：任何外部工具副作用开始前必须持有 Controller 原子 `begin` 返回的 `active` 执行租约；撤销/收紧/过期事务与 `begin` 在同一权威存储串行化——撤销先提交则 `begin` 必拒且无副作用开始；`begin` 先提交则租约被撤销屏障登记为 outstanding，屏障完成前不得声称撤销已排空，在途效果按停止证据/未知效果处置。不存在「最后复核之后、副作用开始之前」被旧授权穿透的窗口。
9. **fail-closed 准入**：profile/工具宿主若不能在副作用前同步执行 `lease.begin` 门与本地执行闸门（同 attempt 串行），不得启用该工具类自动授权，也不得宣称 TOCTOU 已闭合；只能排队/拒绝并审计。

---

## 3. Policy 随包结构（迁移包内审批策略）

### 3.1 线形状（新增 `approval_policy`；保留既有顶层字段）

在现有 `PolicyCategory` 上增补 `approval_policy` 对象（`#[serde(deny_unknown_fields)]`；未知字段/未知枚举值拒绝），其余四个字段保留。**「变更」**：M1 起 `approval_policy` 为 `policy` 类目必需字段；无此字段的旧包按结构解析失败拒绝，线类型/兼容矩阵需随实现同步升级，不能静默按空策略放行。

```json
{
  "authority": "desktop-policy-export",
  "digest": "sha256:<对 approval_policy 规范编码的摘要>",
  "policy_version": 1,
  "requested_host_invoke": [],
  "approval_policy": {
    "schema_version": 1,
    "default_decision": "require_approval",
    "tools": [
      {
        "tool_class": "fs_write",
        "logical_path_prefix": "workspace/",
        "decision": "pre_grantable"
      },
      {
        "tool_class": "terminal",
        "logical_path_prefix": null,
        "decision": "requires_approval"
      },
      {
        "tool_class": "network",
        "logical_path_prefix": null,
        "decision": "denied"
      }
    ],
    "network": {
      "egress_profile_id": "opencode-v1-m1-isolated",
      "egress_policy_digest": "sha256:<profile 中出口策略摘要>"
    },
    "grant_policy": {
      "max_ttl_seconds": 28800
    },
    "resources": {
      "max_wall_clock_seconds": 28800,
      "max_tool_calls": 500
    }
  }
}
```

字段语义与约束：

| 字段 | 约束 |
|---|---|
| `authority` | 必须为 `desktop-policy-export`（既有） |
| `policy_version` | 整数 `>= 1`；与对应迁移事务的 `policy_version` 相等（既有）；同一 task 上相同 version 不得对应不同 digest；只能升级收紧，不得复用旧 version 放宽 |
| `digest` | `sha256:<64 hex>`；**必须等于对 `approval_policy` 规范编码重算的摘要**（「新增」：现有实现只检查格式） |
| `approval_policy.schema_version` | 目前只接受 `1`；其它值校验拒绝（fail-closed） |
| `default_decision` | 只允许 `require_approval` 或 `deny`；**不提供** `auto_approve` 值（自动授权必须另经 pre-commit grant） |
| `tools[]` | `tool_class` 为合法线类型 ID；`logical_path_prefix` 为 `null` 或逻辑相对路径前缀（非空、不以 `/` 开头、无 `..`/空段、按段边界匹配，如 `workspace/` 只匹配 `workspace/` 下，不匹配 `workspace2/`）；同一 `(tool_class,prefix)` 不得重复 |
| `tools[].decision` | `pre_grantable`：允许被 pre-grant 覆盖，未被覆盖时排队；`requires_approval`：永远排队，即使 grant 试图覆盖也拒绝签发；`denied`：直接拒绝并审计 |
| `network` | 绑定 profile 与出口策略摘要（与 docs/14 M1 选项 b 的出口白名单一致，见 docs/18）；profile 未登记或摘要不匹配 → validate 拒绝，不能靠包内声明放宽网络边界 |
| `grant_policy.max_ttl_seconds` | **必填数值上限（「新增」，20-r1 Minor #9）**：整数 `1..28800`（M1 硬上限 `M1_MAX_GRANT_TTL_SECONDS = 28800`，8 小时）；缺字段、非整数、`<=0` 或 `>28800` → validate 拒绝（`invalid_category_content`，details `grant_policy_invalid`）。签发 grant 时必须满足 `0 < expires_at_unix_ms - issued_at_unix_ms <= min(policy.grant_policy.max_ttl_seconds, 28800) * 1000`；超限拒绝 `grant_ttl_exceeds_bound` 并落审计。不再保留「建议/待 Owner 确认具体最大值」的开放表述；该数值进入 policy digest 与 Ready 凭据链 |
| `resources` | 仅用于绑定与展示/准入；审批语义不据此自动批准任何工具 |

### 3.2 规范编码与摘要

- 规范编码（「新增」可执行定义）：UTF-8 JSON、对象键按字节字典序排序、无多余空白、整数无前导零、禁止重复键、字符串不做隐式 Unicode 归一（保留原码点）；数组保持语义顺序（`tools` 在算摘要前按 `(tool_class, logical_path_prefix)` 规范排序后比较/编码，避免导出顺序造成伪差异）。
- `digest = "sha256:" + hex(SHA-256(canonical_json(approval_policy)))`。
- 摘要证明内容一致，不单独证明来源；来源由认证通道/上传会话与 manifest 绑定（docs/02 §11.2 既有语义）。`digest` 覆盖 `approval_policy` 正文；`authority`/`policy_version`/`requested_host_invoke` 由既有独立校验覆盖，不随该摘要变化。
- 摘要进入 Ready 凭据与 commit 凭据链（§4.3）：`ReadyCredential` 在 validate 阶段签发，增加 `policy_digest` 字段；grant 在 Ready 后签发并绑定同一摘要；commit 记录/目标 attempt 绑定 `grant_id/grant_version`。

### 3.3 validate 阶段校验顺序（确定性，失败即拒绝并审计）

1. 既有包级准入顺序不变：非 JSON/非对象根 → `malformed_package`；拒斥类目（如 `approval_responder`）或未知顶层键 → `rejected_category`（优先于缺失类目）；缺必需类目 → `missing_required_category`；嵌套未知字段/未知枚举等结构解析失败 → `malformed_package`（实读 `package.rs:151-296` 与 docs/15）。`approval_policy` 在既有 `policy` 类目解析后按以下顺序补充校验。
2. `authority/policy_version/digest` 基础校验（authority 精确匹配、digest 合法、`policy_version` 与迁移事务一致）——保持既有行为。
3. **重算摘要与有界输入**：按 §3.2 计算 `approval_policy` 摘要并与 `digest` 比较，不一致 → `invalid_category_content`（category=`policy`），不签发 Ready 凭据。包总大小由现有 `MAX_PACKAGE_SIZE`（16 MiB）及上传分块上限约束（`execution.rs:48,1526-1538`）；「新增」`approval_policy` 规范编码与解析设置显式硬上限：原始 JSON 字节 `<= 1 MiB`、嵌套深度 `<= 32`、节点数 `<= 50000`（超过 → `invalid_category_content`，details `bounds_exceeded`），与 docs/18 探针输入上限一致，防止恶意嵌套在规范编码阶段放大资源消耗或造成递归栈溢出（AGENTS.md 第 15 条）。校验同时检查 `grant_policy.max_ttl_seconds` 为整数且 `1..28800`（缺/越界 → `invalid_category_content`，details `grant_policy_invalid`）。
4. **版本单调与收紧**：同一 task 已有更早策略记录时，新 `policy_version` 必须严格大于旧值；比较新旧规范内容，若新策略放宽了任何旧 `denied`/未声明范围或扩大 `pre_grantable` 范围 → `invalid_category_content`（details: `policy_widening`），拒绝（docs/02 §11.1「低层不得放宽上层禁止项」「首期不支持的策略必须显式拒绝」）。
5. **策略上限交集**：与服务器组织/项目/任务上级策略求交；包内试图覆盖上级 `denied` 或扩大范围 → 拒绝（不静默裁剪）；上级本身更严时以更严为准并在有效策略记录中注明来源。有效策略记录绑定 `effective_policy_version/policy_digest`。
6. **网络边界绑定**：`network.egress_profile_id` 必须是已登记 profile，`egress_policy_digest` 必须等于该 profile 当前受审白名单摘要（docs/18）；不匹配拒绝。
7. **`requested_host_invoke` 闸门**：保持既有 PR#10 注册表状态闸门；`mutation=true`/未登记方法在 `POST /v1/migrations/{id}/validate` 拒绝为 `package_rejected`（HTTP 422，`details.kind=host_invoke_gated`）。此项先于任何审批语义，见 §7。

### 3.4 生效与运行期收紧

- 导入验证通过后，服务端 `policy` 类目成为该 attempt 的权威策略；attempt 绑定 `(policy_version, policy_digest)`，不可在 attempt 内静默更改。
- 运行期权威收紧（操作者/组织策略）：「新增」Controller 原子提交新 `policy_version`（递增）与 `policy_digest`，使 `grant_version` 递增；旧的未兑换 grant 置 `revoked`（reason=`policy_superseded`），已兑换 grant 下一次自动授权判定为 `revoked`；旧 `grant_version` 的待决审批作答被拒（`stale_grant_version` 或 `fingerprint_changed`，按 §5 优先级）；被收紧为 `denied` 的范围不再允许排队；已开始的外部操作不宣称撤回，按未知效果/复核语义处理。
- 「已有批准不自动续用」：迁移后旧 attempt 的任何批准记录都不携带到新 attempt（`approval_responder` 类目本身被包类目表拒绝，docs/14 §2 缺口 4）；新 attempt 的请求按新 attempt/epoch 重新创建、重新裁决。

---

## 4. Pre-commit grant 签发与兑换

### 4.1 对象与状态

```text
Grant {
  grant_id, tenant_id, task_id, migration_id,
  policy_version, policy_digest, grant_version,
  scope: [ { tool_class, logical_path_prefix | null } ],
  issued_by (DevicePrincipal), issued_at_unix_ms, expires_at_unix_ms,
  state: issued | redeemed | expired | revoked,
  redeemed_attempt_id | null, redeemed_epoch | null, redeemed_at_unix_ms | null,
  terminal_reason | null
}
```

固定状态转换表（全部经显式状态表并落审计）：

| from | to | 触发 | 说明 |
|---|---|---|---|
| `issued` | `redeemed` | commit 事务内兑换（§4.3） | 唯一可用授权路径；同时绑定 `attempt_id/execution_epoch` |
| `issued` | `expired` | `now > expires_at` 时在兑换/查询/定时扫描中发现 | 未用授权失效 |
| `issued` | `revoked` | owner 显式撤销 / 策略收紧（`policy_superseded`）/ 迁移 abort | 不可再兑换 |
| `redeemed` | `revoked` | owner 撤销 / 策略收紧 / 管理性撤权 | 对**后续**自动授权请求生效；已执行副作用不撤回 |
| `redeemed` | `expired` | `now > expires_at` 时在下一次自动授权评估中发现 | 对**后续**自动授权请求生效；进入排队兜底 |
| `expired` / `revoked` | — | 终态 | 不允许复活；重签是新的 grant 对象（新版本） |

约束：

- 每个 migration 任一时刻至多一个非终态 grant；重复签发同 idempotency key 幂等重放，不同内容冲突拒绝并审计。
- `grant_version` 为同 migration 授权代际：首次签发从 1 开始；每次显式撤销、策略收紧/替换签发时单调递增，旧代际不得复用；审批记录、作答和 commit 兑换都按当前代际校验。
- grant scope 必须是有效策略中 `decision=pre_grantable` 的子集；包含 `requires_approval`/`denied`/未声明项 → 签发拒绝 `undeclared` / `disabled`（对齐 #111 前置拒因），不得扩权。
- grant 过期时间由 owner 显式设定，但**强制受 §3.1 `approval_policy.grant_policy.max_ttl_seconds` 数值上限约束（20-r1 Minor #9）**：签发时要求 `0 < expires_at_unix_ms - issued_at_unix_ms <= min(policy.grant_policy.max_ttl_seconds, 28800) * 1000`（M1 硬上限 `M1_MAX_GRANT_TTL_SECONDS = 28800`）；超限不签发并返回 `grant_ttl_exceeds_bound` + 审计，`max_ttl_seconds` 缺失/非法使 validate 失败（§3.1/§3.3），不再保留开放建议或 Owner 逐次确认的表述。

### 4.1a 幂等域（P2-1，新增，待 Owner 追认）

AGENTS.md 第 12 条要求：幂等键跨重启稳定、查重先于 gate、fingerprint 内生（非调用方提供）、有保留策略、禁止并行迁移。M1 对 grant 签发/撤销、审批创建/作答、执行租约 `begin/settle` 统一采用以下幂等域定义：

- **键空间**：`idempotency_key` 属于服务端记录的命名域 `(tenant_id, authenticated_principal_id, operation, resource_scope, idempotency_key)`，其中 `operation ∈ {grant_issue, grant_revoke, policy_tighten, approval_create, approval_answer, lease_begin, lease_settle}`，`resource_scope` 至少含 `task_id`/`migration_id` 或 `attempt_id` 等目标对象。跨租户/跨主体/跨操作复用同一 key 互不命中、不得泄露存在性；`idempotency_key` 须为有长度上限的标量字符串。
- **内生 fingerprint**：`request_fingerprint = SHA-256(canonical_json({operation, resource_scope, semantic_request_body}))`，由 Controller 从通过认证与结构校验的请求正文、绑定对象与当前服务端语义版本自行计算；**不接受调用方传入 fingerprint 字段**（`deny_unknown_fields` 拒绝）。
- **查重顺序**：在认证/租户作用域解析之后、任何状态机 gate/授权评估/配额判断之前先查幂等记录（查重先于 gate）。命中同 key 且同 fingerprint → 返回原持久化结果（含原状态码/裁决），**不重复执行转换、不重复签发/撤销、不重复落业务审计**；命中同 key 不同 fingerprint → 拒绝 `idempotency_conflict`（并落拒绝审计），不得覆盖旧记录。首次执行的结果（含成功与业务拒绝的持久结果）与最终状态在同一持久事务写入；记录持久化 `{status, code, body}`（成功为 `200` + 响应 JSON；业务拒绝为原 HTTP 状态、原错误码与完整错误响应体），重放时按原状态码与错误形状返回（不会把拒绝重放成 200，也不重复评估 gate 或改写业务状态）；失败未提交不留半截幂等记录。
- **跨重启稳定**：幂等记录随 Controller 权威状态持久化（与目标 grant/审批/租约同存储事务），重启后仍能重放/冲突；不得用进程内缓存作为唯一查重依据。
- **保留策略**：幂等记录保留到目标迁移终态后至少 30 天（M1 留证窗口内不得清理；更细策略待 Owner 追认），过期清理也必须先确保目标迁移已终态且无待决审批/活跃租约；清理动作落审计。
- **并发与并行**：同一幂等域的并发首次请求由权威存储原子裁决（恰一个成功，其余重放同一结果或冲突拒绝）；同一 migration 不允许并行迁移/并行兑换（§4.3 G7），同 attempt 的权限决策与执行租约串行（§4.6）。

### 4.2 签发时机与权威性（「变更」：相对 docs/14 §3「发起时形成」的时机澄清）

docs/14 §3 写「用户在发起『夜间转移』时显式勾选……形成 pre-commit grant 对象」。UI 勾选仍在桌面发起「夜间转移」时收集，但**权威 grant 记录在 validate 通过、策略正文与摘要已校验且迁移进入 `Ready` 之后、`SourceReleased`/`commit` 之前**由 Controller 持久签发（这是对 docs/14 §3 字面「发起时形成」的变更，不改变「pre-commit」约束；当前 `validate` 在 `Exporting/Validating` 校验通过后进入 `Ready` 并签发 `ReadyCredential`，`execution.rs:2083-2344`，`ValidateBody` 为空且 `deny_unknown_fields`，故不向 validate 请求体塞入 grant 字段）：

1. 桌面 UI 在发起时收集 owner 勾选的范围与过期时间（本地意图数据），待 `validate` 返回 `Ready` 与 `policy_digest` 后再提交；意图不写为权威 grant。
2. Controller 在迁移处于 `Ready`（`ReadyCredential` 已签发）且尚未 `SourceReleased`/`Committed`/`Aborted` 时校验：`migration_id` 属于该租户；`ReadyCredential` 未过期且绑定当前迁移；`policy_version/policy_digest` 等于已校验包/有效策略；scope ⊆ `pre_grantable`；`expires_at_unix_ms` 有效且满足 §4.1 强制 TTL 上限（`0 < expires_at_unix_ms - issued_at_unix_ms <= min(max_ttl_seconds, 28800) * 1000`，超限返回 `grant_ttl_exceeds_bound` 并落审计）；无其它非终态 grant；幂等查重已完成（§4.1a）。
3. 持久化 grant `issued` 并落审计/事件 `grant_issued`；随后才允许进入源端释放/commit。若校验失败，返回显式拒绝并落审计，不产生 grant。
4. 若 Owner 未勾选或未调用签发，则不签发 grant；所有声明范围内工具请求都走排队（仍可次日人工作答）。

**新增接线操作（实现期需在 docs/02 §3 路由表补项）**：当前仓库既有路由表没有 grant 操作（`daemon.rs:30-48` 实读），且 `ValidateBody {}` 不可扩字段（`e2.rs:65-67`）。建议增加认证操作 `POST /v1/migrations/{id}/grant`（`DevicePrincipal`，幂等键；新增请求体携带 `migration_id/policy_version/policy_digest/scope/expires_at`，`deny_unknown_fields`）签发、`POST /v1/migrations/{id}/grant/revoke` 撤销，并在 `GET /v1/migrations/{id}` 返回 grant 的可验证引用（不泄露凭据）。具体路由名/线类型在 M1 E2/E6 实现评审定稿；无论路由名如何，签发点、绑定、幂等与审计要求按本节/§4.1/§4.3。

理由：发起时策略摘要尚未经服务端校验，若提前把未校验 digest 写为权威，会引入「先授权后确认策略内容」的 TOCTOU；把权威签发放到 validate 后的 `Ready` 阶段既满足「pre-commit」，又保证 grant 绑定的是已验证摘要。UI 仍可在发起时一次性收集意图。

### 4.3 commit 事务内兑换（绑定 attempt）

`commit`（Controller 权威事务）在**同一个原子提交**中完成：校验 Ready 凭据（含 `policy_version + policy_digest`）→ owner 从源切到目标 → `execution_epoch` 递增 → 新增目标 `attempt_id` / `platform_instance_id` 绑定 → 写 `StartIntent(Issued)` → **兑换 grant**。既有幂等查找（同 key/同 fingerprint 返回原响应，不同内容冲突）与迁移阶段/Ready 凭据校验保持现有顺序和错误码，先于 grant 兑换；grant 兑换仅在这些校验通过后按下表**固定优先级**判定，命中即拒，整个 commit 不产生部分生效并落 `grant_redeem_rejected` 审计：

| 顺序 | 条件（命中即停） | 拒绝 `details.reason` | 说明 |
|---|---|---|---|
| G1 | 无 grant，或 grant 不属于同 tenant/task/migration | `grant_missing` | 不泄露跨租户 grant 存在性 |
| G2 | grant 已撤销，或所属迁移已 abort | `grant_revoked` | 撤销优先于过期/版本不匹配 |
| G3 | grant 当前状态为 `expired`，或 `now > expires_at_unix_ms`（同一 Controller 时钟；状态仍 `issued` 时先原子落 `issued→expired`） | `grant_expired` | 过期不得晚到复用 |
| G4 | grant 当前状态不是 `issued`（如 `redeemed` 且非既有幂等重放） | `grant_not_issued` | 不允许二次兑换 |
| G5 | `grant.policy_version`/`grant.policy_digest` 不等于有效策略版本/摘要 | `policy_digest_mismatch` | 策略收紧后旧授权被拒 |
| G6 | `grant.grant_version` 不等于当前授权代际 | `stale_grant_version` | 代际单调递增 |
| G7 | 存在第二个非终态 grant，或迁移不满足唯一兑换前提 | `grant_conflict`（「新增」） | fail-closed；不静默挑选 |
| — | 全部通过 | 无拒绝 | 原子兑换并 commit（见下） |

注：同一 migration 已 `Committed`/`Resumed` 的幂等重试在既有 commit 幂等/阶段校验处返回既有结果/错误码（如 `credential_replayed`/`not_committable`），不进入本表、不二次兑换；grant 兑换与迁移阶段校验在同一权威事务内持久化。

兑换成功写入：

- `grant.state = redeemed`、`redeemed_attempt_id = 新 attempt_id`、`redeemed_epoch = 新 epoch`、`redeemed_at`；
- `commit` 记录/凭据绑定 `grant_id`、`grant_version`、`policy_digest`；目标 attempt 记录绑定同一策略摘要与 grant 标识（「变更」：现有 `ReadyCredential` 只绑定 `policy_version`，需增加 `policy_digest`/`grant_id`/`grant_version`）；
- 事件 `grant_redeemed` 与 applied 审计；拒绝落 `grant_redeem_rejected` 审计（AGENTS.md 第 13 条）。

**四类失败语义对齐**：

- persist-first：候选状态克隆后一次性持久化；落盘失败不改内存/磁盘，grant 仍为 `issued`、迁移不前移；返回明确失败，不假装成功。
- commit 成功但回复丢失：客户端按权威查询看到 `Committed` 且 grant `redeemed`，不重兑、不重放本地执行；重复 commit 不做第二 attempt。
- commit/abort 竞争：权威存储互斥裁决；abort 先到 → 「新增」明确 abort 成功即把未兑换 grant 置 `revoked`（reason=`migration_aborted`）；commit 先到 → abort 按既有「已 commit 必须反向迁移回收」拒绝。
- 启动成功但确认丢失：按既有稳定 attempt 身份核对；grant 已兑换绑定到该 attempt，不因重试生成第二 attempt/grant。

### 4.4 运行期自动授权判定（精确 provider kind + Controller 执行租约）

Runner 收到 ACP `session/request_permission`（或等价工具权限请求）时：

1. 先将请求作为 `approval request` 提交 Controller 持久化（含 provider options 原样列表——每个选项携带 `option_id/label/kind`，`kind` 为原始字符串并保留未知值，脱敏描述、`expires_at`），**此时不执行任何副作用**；按 §4.1a 幂等域查重：重复同一 `approval_id`/幂等键且 fingerprint 相同返回原记录（不重复创建），同 key 不同 fingerprint 冲突拒绝并审计。
2. Controller 按 §5.2 矩阵原子评估。自动路径的 grant 判定**必须使用显式运行期绑定字段**（不引用 §4.3 的 G1–G6 兑换条件名；G4 要求 `issued` 而运行期要求 `redeemed`，两者语义不同）：
   - `approval.grant_id` 指向的 grant 当前 `state == redeemed`；
   - `grant.tenant_id/task_id/migration_id` 与当前 attempt/approval 一致（跨租户不泄露存在性）；
   - `grant.redeemed_attempt_id == attempt_id` 且 `grant.redeemed_epoch == execution_epoch`；
   - `grant.policy_version == attempt.policy_version` 且 `grant.policy_digest == attempt.policy_digest`（当前有效策略摘要）；
   - `grant.grant_version == attempt.grant_version`（当前授权代际）；
   - grant 未被撤销（含 `policy_superseded`/`migration_aborted`/撤权），且 `now <= grant.expires_at_unix_ms`；
   - `request.scope ⊆ grant.scope` 且请求/审批记录的 `policy_version/policy_digest/scope/attempt/epoch/grant_version` 与当前一致；
   - provider options 满足下方精确 kind 规则。
3. Provider options 精确规则（20-r1 Major #6）：
   - 已知 kind 集合固定为 `{allow_once, allow_always, reject_once, reject_always}`；缺失 kind、空串/非标量或不在集合内的值一律视为未知 kind，不按 label/name/子串推断，不因未知 kind 被忽略而继续自动批准。
   - `option_id` 必须为非空唯一标量字符串；重复 `option_id` 视为歧义，不自动批准。
   - **仅当所有选项 kind 均属于已知集合、`option_id` 唯一且恰好存在一个 `allow_once` 时**，自动路径选择该唯一 `allow_once`；自动路径永不选择 `allow_always`。选项列表中同时存在 `reject_once`/`reject_always` 或其它已知非 allow 选项不构成歧义（只要恰有一个 `allow_once` 且其 `option_id` 唯一）。
   - 零个 `allow_once`（例如只有 `allow_always` 或仅 reject 类）、多个 `allow_once`、重复 `option_id`、未知/缺失 kind → 不自动批准，创建/保持 `pending` 并进入排队，落对应审计原因（`auto_grant_no_allow_once`、`multiple_allow_once`、`duplicate_option_id`、`unknown_permission_kind`）。
4. 命中且合法 → Controller 在同一持久事务中落 `auto_approved` 决定（记录选中 `option_id`、`grant_id`、命中 scope、选项指纹）并签发 `ExecutionLease`（状态 `issued`，含单调 `fence_token`、`lease_id`、选项指纹、短 `expires_at`，详见 §4.6），同时落审计/事件；返回 Runner 决定与 lease 引用。**此时仍不得执行副作用**，Runner 必须按 §4.6 调 `lease.begin` 成功后才能回传选项给 provider。
5. 未命中（无 grant、过期、撤销、范围外但策略声明允许、绑定/策略失配、provider options 不满足精确规则、或 profile 无 `lease.begin` 能力）→ 创建/保持 `pending` 审批记录，任务经转换表进入 `WaitingApproval`，Runner 停止派发新副作用但保持可恢复；不得失败退出，不得自动拒绝成失败（除策略 `denied`/`undeclared` 前置拒绝外）。`lease.begin` 被拒/失败时 Runner 不得应用 allow 选项，按 §4.6 返回拒绝/保持排队并审计。
6. 人工作答选中 allow 选项（§5.3）同样由 Controller 在作答接受的持久事务内签发 `ExecutionLease`（状态 `issued`，绑定所选 `option_id` 指纹与当前 fence）；Runner 应用前同样必须 `lease.begin` 成功。拒绝类选项不签发租约、不产生副作用。

### 4.5 过期与撤销的生效点

- 未兑换 grant 过期：兑换拒绝 `grant_expired`，记录 `issued→expired` 审计；不得晚到复用。
- 已兑换 grant 过期/撤销：在 Controller 原子事务中转换 `redeemed→expired/revoked`（落审计）、递增 attempt `fence_token`，并把该 attempt 所有 `issued` 状态执行租约原子置 `revoked/expired`（`begin` 必然拒绝，无副作用开始）；本次及后续请求不走自动路径，转入排队（过期）或以 `revoked` 拒绝（显式撤销，见 §5 决策表）。
- 已在 `active` 的在途租约属于 outstanding decision：撤销/收紧/过期不得原地将其改为 `revoked` 或声称已撤回已开始副作用；必须由撤销屏障等待 Runner 用该租约的不可变 `fence_token` 调 `lease.settle`（即使 `current_fence` 已推进仍允许；见 §4.6 settle 例外），或超时转未知效果复核（docs/01 §7），期间不得宣称「撤销已排空/无在途执行」（§4.6）。
- 对已产生的 pending 审批：若 grant 被撤销，pending 记录本身不自动批准；作答校验继续按审批/grant 状态裁决（若审批/grant 已撤销 → `revoked` 拒绝迟到作答并关闭记录）。人工作答若在 policy 仍允许范围内且审批未被撤销，仍可由 owner 显式作答（并按下条走执行租约）；但这不来自 pre-grant 自动授权。
- 撤销/过期不追溯撤销已执行的工具副作用；待核查的外部效果沿用 docs/01 §7 未知效果语义。

### 4.6 执行租约 / fencing / 撤销屏障（「新增」，20-r1 Blocking #1，待 Owner 追认 P1-1）

**与 #111 的诚实关系**：EvoBuddy #111 的 `APPROVAL_GATE` 在单进程内持有批准状态跨 host-handler 执行（`eb-plugin-ext-loader/src/lib.rs:1139-1145`；`82c35e6:1224-1245`），因此其「批准→执行」之间不存在分布式撤销窗口。EvoRemote 的 Controller 与 Runner 跨进程/跨容器，不能在一个进程内持有锁跨越外部工具副作用；**本设计不宣称与 #111 等价，也不通过本地复核冒充等价**。闭合方式是把「授权裁决」与「副作用开始」之间的顺序性显式化为 Controller 权威存储中的租约状态转换与单调 fence；若该机制未实现或 profile 不支持，按下方 fail-closed 准入，不启用自动授权，也不宣称 TOCTOU 闭合。

**对象**：

```text
ExecutionLease {
  lease_id, tenant_id, task_id, migration_id, attempt_id, execution_epoch,
  approval_id, decision_kind: auto_approved | human_answered,
  grant_id | null, grant_version,
  policy_version, policy_digest,
  option_id, option_fingerprint, lease_scope,
  fence_token,                     // 签发时 attempt.current_fence 的不可变快照；begin 必须等于 current_fence，settle 以此校验
  state: issued | active | settled | cancelled | revoked | expired,
  issued_at_unix_ms, expires_at_unix_ms,
  begun_at_unix_ms | null, settled_at_unix_ms | null,
  settlement: null | applied | not_applied | unknown,
  revoke_requested_at_unix_ms | null,
  outstanding_timeout_at_unix_ms | null,
  unknown_effect_review_id | null
}
```

`fence_token` 是 attempt 级单调递增 uint64（从 1 起）：每次策略收紧/版本变更、grant 撤销/过期/替换、审批撤销、迁移 abort、attempt/epoch 切换或管理性撤权时，在**同一权威事务**中 `current_fence += 1`。租约签发与 `lease.begin` 均要求 `fence_token == attempt.current_fence`；签发新租约、`begin`、自动/人工授权裁决及事件/审计一律拒绝旧 fence（`fence_mismatch`）。

**settle 例外（20-r2 Blocking #1；20-r3 术语统一）**：租约的 `fence_token` 在签发时写入且不可变，`begin` 成功要求 `lease.fence_token == attempt.current_fence`，因此在 `active` 租约上该字段**恒等于 begin 时的 fence**（不存在单独的 `begun_fence_token` 字段，二者不再需要区分且已删除冗余字段）。`lease.settle` 对处于 `active` 的租约按 **`lease.fence_token`** 校验（不要求等于可能已被撤销/收紧/过期推进的 `attempt.current_fence`）：这保证 `begin` 先于撤销提交时，该 outstanding lease 仍能结算并排空撤销屏障，而不必只能等超时升级。该例外**仅限**报告终态结果（`applied`/`not_applied`/`unknown`）与 `active→settled` 转换，不授予执行许可、不让 `issued` 租约可 `begin`、不签发新租约或新授权；对撤销后排队的请求，`begin`/新租约仍按 `fence_mismatch`/`lease_revoked` 拒绝。非 `active` 租约（`issued`/`revoked`/`expired`/`cancelled`）的 `settle` 或请求 `fence_token != lease.fence_token` 的 `settle` 一律拒绝（`lease_not_active` / `fence_mismatch`）；已 `settled` 租约的重复 `settle` 由 §4.1a 幂等域先于状态检查返回原持久结果（同 fingerprint），不同 `settlement` 值视为冲突拒绝并审计。

**固定状态表**（全部经显式状态表，非法转换拒绝并审计；终态不允许复活）：

| from | to | 触发 | 语义 / 副作用许可 |
|---|---|---|---|
| `issued` | `active` | Runner 调用 `lease.begin`，权威事务校验通过 | 唯一允许 Runner 开始外部副作用的转换；进入即记为 outstanding decision |
| `issued` | `revoked` | grant/审批撤销、策略收紧、abort、权限撤权（同事务 `fence_token += 1`） | 未开始副作用；后续 `begin` 必拒 `lease_revoked`（或 `fence_mismatch`） |
| `issued` | `expired` | `now > expires_at_unix_ms` 或该 attempt 授权过期 | 未开始副作用；`begin` 必拒 `lease_expired` |
| `issued` | `cancelled` | Runner 在 begin 前明确放弃（如请求已过期/上游取消）且无副作用 | 不产生效果；审计保留 |
| `active` | `settled` | Runner 调 `lease.settle` 报告结果；校验 `active` + `fence_token == lease.fence_token`（允许 `current_fence` 已因撤销/收紧/过期推进，见 settle 例外） | 记录 `settlement`（`applied`/`not_applied`/`unknown`）；释放该 outstanding decision，更新撤销屏障；不授予新的执行权限 |
| `active` | `expired` | `now > lease_timeout` 或撤销屏障截止仍无 settle | **超时转未知效果**：写入 `unknown_effect_review_required` / `unknown_effect_review_id`（docs/01 §7），不得标记为未执行或已撤回；释放屏障为 unknown-effect-escalated |
| `active` | `revoked` | 不允许直接转换 | 在途 effect 不可被撤回；撤销仅登记 `revoke_requested_at`，等待 settle 或超时进入未知效果复核 |

**`begin` 与撤销的原子排序（核心不变量）**：`lease.begin` 的校验与 `issued→active` 转换、以及撤销/收紧/过期事务的 `fence_token += 1` + issued 租约撤销，必须在**同一权威存储的同一串行化事务/锁**（AGENTS.md 第 6–8 条：持久化存储互斥或 flock/事务序列化；16 线程 × 1200 轮回归与变异验证见 §8 G1）内执行。校验字段：租户/task/migration/attempt/epoch 为当前 owner；审批决定存在且未被撤销；grant 路径仍满足 §4.4 显式绑定（若为 pre-grant）；`lease.state == issued`；`lease.fence_token == attempt.current_fence`；`now <= lease.expires_at`；请求/选项指纹一致；profile 声明支持执行前 gate。因此：

- **撤销先提交** → `current_fence` 递增且该 lease 已 `revoked/expired`，`begin` 校验失败（`lease_revoked`/`lease_expired`/`fence_mismatch`），Runner 不获得 `active`，**不产生外部副作用**。
- **`begin` 先提交** → 事务校验 `lease.fence_token == attempt.current_fence` 后返回 `active`（租约保留不可变 `lease.fence_token`，即 begin 时 fence）并登记 outstanding decision；随后提交的撤销递增 `current_fence`、拒绝任何旧 fence 的新 `begin`、新授权裁决与租约签发（`fence_mismatch`），但不得把该 `active` 租约改成 `revoked`，而是登记撤销屏障等待其用 `lease.fence_token` 调 `settle`（settle 例外）；撤销事务/事件不得声称在途效果已撤回，只能表述为 `revocation_pending_unknown_inflight`，直到结算或超时转未知效果复核（`unknown_effect_escalated`）。`begin` 先提交后该活跃租约的 `settle` 必须成功可结算（不得因 `current_fence` 已推进而拒绝），否则屏障将永远只能靠超时升级——这是 G2/G5 并发回归显式锚定的语义。
- Runner 不得在 `begin` 成功前把 allow 选项交给 provider；`begin` 失败时不得执行副作用（可按 §5.3/转换表拒绝该请求并保持/进入排队或 Blocked，落审计）。

**撤销屏障**：每个 attempt 持久化 `revocation_barrier { barrier_id, triggered_by, fence_at_trigger, state: draining | drained | unknown_effect_escalated, pending_lease_ids, started_at, deadline }`。当撤销/收紧/过期事务提交后：所有旧 fence 的 `issued` 租约已原子撤销；屏障状态初始为 `draining` 若存在 `active` outstanding leases，否则 `drained`。屏障仅在：所有登记 `active` 租约均 `settled` 时转 `drained`；或到达 timeout 且未结算租约各生成未知效果复核记录后转 `unknown_effect_escalated`。任何 API 响应、审计摘要或迁移步骤凡声称撤销已生效/已无旧授权执行，必须读取屏障状态：`draining` 时返回/记录 `revocation_pending` 且不得声称排空；`unknown_effect_escalated` 时标明未知效果清单。屏障不阻塞已完成的权威状态转换持久化，但阻塞「撤销已完成」的对外声明与依赖排空前提的后续步骤；崩溃重启后从持久记录恢复屏障并继续等待/超时升级。

**Runner 本地执行闸门（同 attempt 串行）**：

1. 每个 attempt 同时至多一个 `active` execution lease；收到 `active` 后，Runner 在本地执行闸门中原子登记该 lease 与 fence，核对当前 attempt/epoch/runtime 状态与 `WaitingApproval` 转换表路径（若需进入/退出 `WaitingApproval` 按既有转换表执行，非法转换拒绝并审计）。
2. Runner 只把该 lease 绑定的 `option_id` 原样回给 provider，且只应用一次；不得用本地 `AutoApprove` 或缓存推断其它选项/ grant。若把选项交给 provider 失败或确定未发生副作用，调 `lease.settle(not_applied)`；副作用已发生/结果不确定则 `applied`/`unknown`（对应外部效果核查语义）。
3. Runner 在外部副作用开始前不得提前释放该 lease；若控制通道中断，Runner 不得凭旧 lease 继续开始新的副作用（已有 `active` 的调用按既有运行期容错仅完成该单次动作并在恢复后补 settle；无法确认则按 unknown 结算）。Runner 重启后不重建内存授权，按 Controller 权威 lease 状态核对，未知一律进复核。

**Profile fail-closed 准入（不变量 9）**：运行期 profile 必须声明 `execution_gate: { lease_begin_required: true, adapter: <受支持适配器> }`，且工具宿主在同一执行路径上提供同步 pre-effect 钩子以完成 `lease.begin` 与本地执行闸门；缺少该能力、声明未知/不匹配、或适配器无法在副作用前完成调用时，Controller/ Runner 对相应工具类**不得进入自动批准路径**（`auto` 路径关闭；请求保持 pending 排队或按策略拒绝），落审计 `lease_begin_unsupported`，不得以「Runner 执行前再查一次」降级冒充闭合。M1 隔离实验选项 b 的 profile 若尚未具备该钩子，则 M1 自动授权门保持关闭（仅排队兜底 + 人工作答；人工作答同样经 lease begin），直到实现并满足 §8 G1–G6。

**控制面接线（实现期需在 docs/02 §3 路由表补项）**：除 §4.2 的 grant 路由外，新增 RunnerPrincipal 认证操作 `POST /v1/tasks/{task_id}/leases/{lease_id}/begin` 与 `POST /v1/tasks/{task_id}/leases/{lease_id}/settle`（请求体 `deny_unknown_fields`，含 `attempt_id/execution_epoch/fence_token/idempotency_key`；settle 另含 `settlement`，其中 `fence_token` 为该租约的不可变 `lease.fence_token`，即 begin 时 fence）；`GET /v1/tasks/{task_id}/attempts/{attempt_id}/barrier`（当前 owner 可读）返回撤销屏障/在途租约状态（不泄露跨租户）。跨租户/错误 attempt/旧 fence 的 begin 拒绝且不泄露存在性；settle 仅接受 `active` 租约且 `fence_token == lease.fence_token`（不要求等于当前 fence），非 active/错误 fence 拒绝；路由名可在 M1 实施评审定稿，但原子排序、持久化与 fail-closed 语义不可省略。

---

## 5. Grant / 审批过期与撤销裁决矩阵（state→reason）

### 5.1 评估状态枚举对齐 #111

**直接复用 EvoBuddy #111 `host_invoke.rs` 的 5 态 `ApprovalState` 语义与命名**作为审批 gate 状态（`approved` / `pending` / `revoked` / `invalid` / `unavailable`），并使用 #111 的 6 个拒因串（`disabled` / `undeclared` / `not_approved` / `revoked` / `fingerprint_changed` / `integrity_unavailable`）。对齐来源：

- `ApprovalState::{Approved,Pending,Revoked,Invalid,Unavailable}`（EvoBuddy `origin/main` `crates/plugins/eb-plugin-ext-loader/src/host_invoke.rs:115-121`；#111 合并提交 `82c35e6` 同文件 `:113-119`）；
- `RejectionReason::{Disabled,Undeclared,NotApproved,Revoked,FingerprintChanged,IntegrityUnavailable}`（同文件 `origin/main:25-32`，字符串映射 `:34-44`；`82c35e6:23-30`）；
- `rejection_for_report` 的确定性映射（`origin/main:594-607`；`82c35e6:538-551`）与 EvoPlugin-Spec PR#9 §6.5 映射表。

EvoRemote 的「指纹」对象从插件的 `{capabilities, execution, content_hash}` 变为任务的 `{policy_version, policy_digest, scope(tool_class+logical_path_prefix), attempt_id, execution_epoch, grant_version}`（对象不同，形态相同）。

**命名域与映射（「新增/明确」：不重命名既有 HTTP 原因串）**：`#111` 的 5 态 + 6 拒因是**授权闸门**（Controller 自动裁决记录、审计/事件与持久拒因记录）的机器值；既有 `POST /v1/tasks/{id}/approvals/{approval}/answer` 的 409 `approval_rejected` `details.reason` 是对外线协议，M1 **不改名**既有 6 个 reason（`already_answered`/`expired`/`stale_epoch`/`stale_attempt`/`stale_grant_version`/`unknown_option`），仅在无既有对应项时新增 `revoked` 与 `fingerprint_changed`。两者确定性对应如下；同一事件落审计/事件时同时记录 `gate_state`/`gate_reason`（若适用）和对外 `reason`，不产生双真相：

| 场景 | 审批 gate `state`/`reason`（#111 命名） | `answer_approval` 对外 `reason`（既有/新增） |
|---|---|---|
| 当前授权有效、允许自动通过 | `approved` / 无拒绝 | 不适用（请求已自动处理，无待决作答） |
| 无授权/排队等待人工 | `pending` / `not_approved` | 不适用（尚未作答）；作答过期时为 `expired` |
| 显式撤销（审批/grant/迁移 abort） | `revoked` / `revoked` | `revoked`（新增） |
| 绑定或策略指纹失配 | `invalid` / `fingerprint_changed` | `stale_epoch` / `stale_attempt` / `stale_grant_version`（既有细分）或 `fingerprint_changed`（新增：policy 版本/摘要变化） |
| 权威状态不可读/损坏 | `unavailable` / `integrity_unavailable` | 不返回 409 业务裁决；返回既有 503 `authoritative_state_required=true`（fail-closed） |
| 前置禁用/未声明/策略拒绝 | 不入审批态；`disabled` / `undeclared` | 不适用（请求在创建审批前被拒并审计） |
| 请求级校验（非审批态） | 不适用 | `already_answered` / `unknown_option` / 404 `approval_not_found`/`task_not_found` |

**显式策略 `denied` 的结构化区分（20-r1 Minor #10）**：为保持与 #111 `RejectionReason` 6 枚举兼容，命中策略显式 `denied` 的拒因顶层仍为 `state=disabled, reason=disabled`；同时在错误 `details`、事件与审计中写入结构化 `details: { policy_denied: true, denial_kind: "policy_denied", matched_rule: "<tool_class,logical_path_prefix|null>", policy_version, policy_digest }`；而通用任务禁用/冻结/非当前 owner/Stopping 等使用 `details: { policy_denied: false, denial_kind: "disabled", ... }`。消费方以 `details.policy_denied` + `denial_kind` 区分显式策略拒绝与一般禁用，不依赖自由文本；`undeclared` 亦带 `policy_denied: false, denial_kind: "undeclared"`。该结构化字段同时进入审计/事件（拒绝也落审计，AGENTS 第 13 条）。

### 5.2 工具请求授权判定矩阵（固定优先级，命中即停）

本表用于 Controller 对 Runner 送达的 `approval request` 做**自动授权裁决**；次日人工作答走 §5.3，不由本表自动批准。

| 顺序 | 条件（同时成立取序号小者） | ApprovalState | 拒因 / 结果 |
|---|---|---|---|
| 1 | 任务/attempt 处于禁用、冻结、`Stopping/Stopped`，或请求 epoch/attempt 不是当前 owner | 前置（#111 第 1 步语义） | `disabled` + details `{policy_denied:false, denial_kind:"disabled"}`，拒绝并审计（不排队） |
| 2 | 请求 scope 不在策略声明集合内（未声明工具类/路径越界） | 前置（#111 第 4 步语义） | `undeclared` + details `{policy_denied:false, denial_kind:"undeclared"}`，拒绝并审计（不排队） |
| 2a | 请求 scope 命中策略显式 `denied` 项 | 前置 | `disabled` + 结构化 details `{policy_denied:true, denial_kind:"policy_denied", matched_rule, policy_version, policy_digest}`，拒绝并审计（不排队）；与条件 1 一般禁用严格区分 |
| 3 | Controller 权威存储/策略记录/approval 或 grant 记录不可读、损坏，或时钟/授权代际不可判定 | `unavailable` | `integrity_unavailable`，fail-closed 保持阻塞/待核查；不自动批准、不假装成功 |
| 4 | approval 记录或 grant 被**显式撤销**（含 `policy_superseded` / `migration_aborted` / 权限撤权） | `revoked` | `revoked`，拒绝并审计；不自动批准、不降级为排队 |
| 5 | 记录绑定与当前状态不一致：policy_version/policy_digest/scope/attempt/epoch/grant_version 失配，或请求绑定后 provider options 指纹变化 | `invalid` | `fingerprint_changed`，拒绝旧授权并审计；按当前有效策略将本请求重新受理（如仍在声明范围则作为新记录排队） |
| 6 | 无 approval 记录 / 审批仍待决 / 无已兑换 grant / grant 尚未兑换或已过期（自动路径无有效授权）/ 在策略声明内但不在当前 grant scope 内 | `pending` | `not_approved`：持久化 pending 审批记录，Runner 经转换表进入 `WaitingApproval` 排队（不是任务失败） |
| 7 | 命中有效已兑换 grant，且显式运行期绑定字段全部成立：`state==redeemed`；同 tenant/task/migration；`redeemed_attempt_id==attempt_id`；`redeemed_epoch==execution_epoch`；`policy_version/policy_digest` 等于 attempt 当前有效策略；`grant_version` 等于当前代际；未撤销；`now<=expires_at`；scope 覆盖请求；provider options 全部 kind ∈ `{allow_once,allow_always,reject_once,reject_always}`、`option_id` 非空唯一且恰有一个 `allow_once` | `approved` | 不拒绝；持久化 `auto_approved`（仅选择该唯一 `allow_once`）+ 签发 `ExecutionLease(issued)` + 审计；Runner 必须 `lease.begin` 成功后才执行（§4.6） |
| 7a | 显式运行期绑定字段全匹配（或条件 6 排队场景），但 provider options 含未知/缺失 kind、重复 `option_id`、零个/多个 `allow_once`（如仅有 `allow_always` 或仅 reject 类） | `pending`（不自动通过） | `not_approved` + 审计原因：`unknown_permission_kind` / `duplicate_option_id` / `auto_grant_no_allow_once` / `multiple_allow_once`；进入排队等待人工处理（未知 kind 不应答 allow；多个 `allow_once` 不猜测） |

说明：

- **运行期显式绑定字段而非 G1–G6**（20-r1 Major #6）：commit 兑换表（§4.3）中的 G4 要求 grant 为 `issued`，而运行期只接受已兑换的 `redeemed` grant 且要求 `redeemed_attempt_id/redeemed_epoch` 与当前一致；因此本表条件 7 逐项列出运行期字段，不复用歧义的「G1–G6」表述。provider kind 接受集精确为 `{allow_once, allow_always, reject_once, reject_always}`；自动路径还须 option_id 唯一且恰有一个 `allow_once`，reject/no-op 等已知选项并存不造成歧义；未知/缺失 kind、多个/零个 `allow_once` 均不自动批准。
- **优先级要点**：显式撤销（序号 4）与绑定失配（序号 5）必须先于「无有效授权 → pending」（序号 6）判断；否则被撤销的 grant 会被误归为排队，违反 docs/14 §3「grant 过期/撤销生效后旧授权被拒」。
- **过期在运行期矩阵中的归类**：未兑换/已过期的 pre-grant 不构成有效授权，归 `pending`/`not_approved` 并走排队（序号 6）；在 commit 兑换接口上按 §4.3/§5.4 给出具体拒绝原因 `grant_expired`，在人类作答接口上保留既有 `expired`（见 §5.3）。这样既不把过期误报为指纹篡改或撤销，也保持 #111 五态枚举不被扩张。
- **拒因落审计**：条件 1–6 与 7a 的拒绝/降级都要落审计与持久拒因记录（对齐 #111 兜底记录）；审批 DTO 与事件不泄露秘密。
- **策略收紧**：由 §3.4 原子完成，使 `grant_version` 递增、旧 grant 置 `revoked`；后续请求按上表重新评估，命中序号 4 或 5（不是序号 6）。

### 5.3 作答（次日人工批量作答）校验矩阵（保留既有 reason + 新增项）

对 `answer_approval` 的校验按固定优先级（先拒绝先落审计，不修改审批记录）：

| 顺序 | 条件 | reason |
|---|---|---|
| 1 | task/approval 不存在或跨租户 | `approval_not_found` / `task_not_found`（404，不泄露跨租户存在性，AGENTS 第 14 条） |
| 2 | 审批已有作答（含重复提交） | `already_answered` |
| 3 | 审批/grant 处于 `revoked`（或所属迁移 abort/撤权） | `revoked`（「新增」） |
| 4 | `now > expires_at_unix_ms`（先用 Controller 时钟判断并落 `expired`） | `expired`（既有） |
| 5 | `body.execution_epoch` ≠ 审批记录的 epoch 或 ≠ 当前迁移 owner epoch | `stale_epoch`（既有） |
| 6 | `body.attempt_id` ≠ 审批记录 attempt 或 ≠ 当前 owner attempt | `stale_attempt`（既有） |
| 7 | 请求绑定的 `policy_version/policy_digest` ≠ 当前 attempt 有效策略 | `fingerprint_changed`（「新增」，对齐 #111 映射） |
| 8 | `body.grant_version` ≠ 审批记录 `grant_version`，或 ≠ 当前授权代际 | `stale_grant_version`（既有 + 补 current 代际校验） |
| 9 | `option_id` 不在审批记录的 options 中 | `unknown_option`（既有） |
| 10 | 全部通过 | 接受并在同一持久事务签发 `ExecutionLease(issued)`（绑定所选 allow `option_id` 指纹与当前 `fence_token`；拒绝类选项不签发）；仅当 Runner 当前仍为 `WaitingApproval` 且 epoch/attempt/fence 匹配且 `lease.begin` 原子返回 `active` 时 Runner 才应用，否则 Runner 拒绝并落审计（§4.6） |

批处理语义：「新增」多作答逐条独立验证与原子提交；不因一条失败回滚其它条；每个拒绝都落审计；同一条并发作答先到持久者生效、后到者按 `already_answered` 拒绝并审计。

### 5.4 grant 兑换裁决矩阵（commit 入口）

与 §4.3 G1–G7 **同一固定优先级**，命中即停；既有幂等/迁移阶段校验先于本表：

| 顺序 | 条件（命中即停） | 结果 |
|---|---|---|
| G1 | grant 不存在 / 不属于当前 migration/tenant | 拒绝 `grant_missing`（不泄露跨租户存在性） |
| G2 | grant 已撤销，或所属迁移已 abort | 拒绝 `grant_revoked` |
| G3 | grant 当前状态为 `expired`，或 `now > expires_at_unix_ms` | 拒绝 `grant_expired`；状态仍 `issued` 时先原子落 `issued→expired` 并审计 |
| G4 | grant 当前状态不是 `issued`（如 `redeemed` 且非既有幂等重放） | 拒绝 `grant_not_issued`（不二次兑换；已 committed 的幂等重试按既有幂等/阶段语义返回，不进入本表） |
| G5 | policy 版本或摘要不匹配 | 拒绝 `policy_digest_mismatch` |
| G6 | `grant.grant_version` 非当前授权代际 | 拒绝 `stale_grant_version` |
| G7 | 存在第二个非终态 grant，或迁移不满足唯一兑换前提 | 拒绝 `grant_conflict`（「新增」；fail-closed，不静默挑选） |
| — | 全部通过 | 单事务兑换 + commit（§4.3） |

---

## 6. 排队兜底（无人值守审批队列）

- **持久记录**：每个权限请求在 Controller 权威状态落一条 `ApprovalRecord`（`approval_id` 为稳定幂等键，绑定 tenant/task/attempt/epoch/grant_version/policy_version+digest/scope/description/options/expires_at/created_at/status；options 保留原始 `kind` 字符串）。幂等域与查重顺序按 §4.1a（跨重启稳定、fingerprint 内生、查重先于 gate、冲突审计、保留策略）；同一 attempt 仅允许一个活跃 `ApprovalRecord`/执行租约，禁止并行迁移/并行兑换。记录落盘成功后才通知 Runner 进入等待；落盘失败不进入 `WaitingApproval`、不执行工具、返回显式失败并审计（persist-first）。
- **运行期转换**：Runner 通过 `transition_attempt` 执行 `Running → WaitingApproval`，落 applied 审计与 `approval_waiting` 事件；期间停止派发新副作用、保持心跳与控制通道可恢复、不退出、不释放执行权、不新建 writer。作答/过期/拒绝后经转换表 `WaitingApproval → Running`（或 `Blocked`/`Stopping`），非法转换拒绝并审计。
- **离线语义**（docs/02 §7）：笔记本离线时审批保持 `pending` 直到 `expires_at`；默认不自动批准，也不静默自动拒绝；已有 `active` 租约的在途效果在离线/超时后按 §4.6 未知效果复核，不宣称撤回。到期由 Controller 原子置过期、发 `cancelled/deny` 裁决给 Runner（不得执行工具）；Runner 记 `approval_expired`、转回 `Running` 并把拒绝结果交给 Agent（Agent 可继续其它不越权工作或进入 Blocked）；审计留痕。
- **次日批量作答**：桌面重新上线后按 task/attempt 列出 pending 队列，逐条提交 `option_id`；校验按 §5.3（幂等域 §4.1a）；作答持久化并签发 `ExecutionLease(issued)`（仅 allow 选项）后事件 `approval_answered`，Runner 下次拉取/通知时校验并完成 `lease.begin` 后才应用，结束后 `lease.settle`；旧 epoch/attempt/fence、过期、撤销后的作答一律拒绝并审计；撤销屏障按 §4.6 观察在途租约。
- **重启与恢复**：Controller 重启不丢 pending 记录；启动时对账（同 attempt 仍等待则保持队列；已过期则补落过期/关闭；attempt 已终止/被新 epoch fencing 则关闭 `invalid`/`revoked` 并审计，不复活旧请求）。Runner 重启按既有 attempt 恢复语义重新连接，不基于本地内存重建审批。
- **队列可见性与公平性**：按任务/attempt 查询；多请求同一 attempt 串行排队（一次只有一个活跃 `WaitingApproval` 决策，或队列 FIFO 记录多个请求，但不并发自动批准多个）；事件/审计保留到 M1 留证所需期限。
- **C 条件边界**：排队是兜底，不是「夜间无需人工交互」的通过依据；M1 实跑核心任务必须在 pre-grant 范围内达成 0 人工自动通过并留审计链（docs/14 §3 验收门）。

---

## 7. 与 EvoPlugin-Spec #2 RPC 授权面的边界

**结论：Spec#2 的 `host.invoke` 授权面是插件→宿主的宿主能力授权；EvoRemote 审批语义是任务 Runner 的工具权限审批。两者对象、主体、存储与生命周期不同；Spec#2 PR#9 §6.7 / PR#10 的 `mutation=true` 未开放不影响 M1 审批语义，也不被 M1 审批语义打开发。**

### 7.1 各自负责什么

| 维度 | EvoPlugin-Spec #2（PR#9 §6.7 / PR#10） | EvoRemote M1（本文） |
|---|---|---|
| 授权对象 | 插件后端经 `host.invoke` 调用宿主登记服务方法的 `(service,method,capability)` | 任务 attempt 内 Agent 工具权限请求（`ApprovalScope` + policy + pre-grant） |
| 授权来源 | 宿主保存的插件批准记录，绑定 `{capabilities, execution, content_hash}` 指纹（#110/#111） | Controller 权威策略（包内 policy digest）+ Owner pre-commit grant 兑换 + 人类作答 |
| 失败语义 | 六步闸门；授权拒绝 `-32000` + reason + 兜底记录；`mutation=false` 不豁免 | §5 state→reason 矩阵；默认拒绝/排队；persist-first；拒绝落审计 |
| 待决/重审 | 宿主 Settings 展示 pending/invalid，不自动批准 | 运行期 `WaitingApproval` 持久队列 + 次日批量作答 |
| 存储 | EvoBuddy 宿主 `plugin-state.json` 批准/拒绝记录 | EvoRemote Controller 权威状态（不共享存储、不互导） |

### 7.2 PR#10 `mutation=true` 边界（实读对齐）

- 已登记 4 条 `mutation=true` 候选，全部 `status=candidate_not_open`，`Since=0.7.42`：
  - `schedule.schedule`（`schedule.write`，`mutation=true`，`idempotent=false`）
  - `secrets.put` / `secrets.delete` / `secrets.clear`（`secrets.own`，`mutation=true`，`idempotent=true`）
- 既有 4 条 `mutation=false` 读路径为 `open_read_only`：`schedule.list`、`schedule.get`、`secrets.list`、`secrets.get`。
- PR#10 前置条件 P2/P3/P5/P6 仍为 `open`，P4（mutation-aware approval UI/披露/旧批准重审）为 `open_parallel_worker`；均未关闭（`registry/host-invoke-methods.json`）。
- EvoRemote `crates/evoremote-controller/src/registry.rs` 与 PR#10 四条逐条一致；`package.rs` 在 validate 中把 `policy.requested_host_invoke` 中的 `mutation=true` 或未登记方法拒绝为 `package_rejected`（HTTP 422，`details.kind=host_invoke_gated`）。
- **边界裁决**：M1 包内 `requested_host_invoke` 只允许通过 `authorize()` 的读路径或为空；任何 `mutation=true` 请求在 validate 即被拒，不会进入审批/ grant 流程；M1 审批语义不需要、不假设、也不去实现 `mutation=true` 开放。若 M1 任务需要写宿主状态，属超出 M1 范围，需另行立项并在 M2 前按 PR#10 前置条件关闭后重审。
- Spec#2 的批准记录与 `ApprovalState`/拒因命名只作一致性参照：EvoRemote 复用 #111 的 5 态与 6 拒因命名/语义（§5），但不复用其插件指纹、不共享 `plugin-state.json`、不把插件批准当作迁移 pre-grant。EvoBuddy 侧的插件批准不随迁移包携带（`approval_responder` 类目在 v1 包类目表为 rejected）。

---

## 8. 验收门（可判定，进入 M1 实施时逐条配回归）

| # | 判定 | 预期 |
|---|---|---|
| A1 | 包内 policy 摘要校验 | 篡改 `approval_policy` 任一字段但保留旧 digest / 缺字段 / 未知字段 / 未知枚举 → validate 拒绝（HTTP 422，category=policy），不签发 Ready 凭据 |
| A2 | 策略收紧与放宽 | 同 task 用旧 version 提交放宽内容 → 拒绝 `policy_widening`；上级策略 `denied` 被包内声明放宽 → 拒绝 |
| A3 | 网络边界绑定 | `egress_profile_id` 未登记或摘要不匹配 → validate 拒绝 |
| A4 | grant TTL 强制数值上限（20-r1 m9） | `approval_policy.grant_policy.max_ttl_seconds` 缺失/非整数/`<=0`/`>28800` → validate 拒绝 `invalid_category_content` details `grant_policy_invalid`；签发 TTL 超 `min(max_ttl_seconds,28800)` 秒 → 拒绝 `grant_ttl_exceeds_bound` 并审计；等于上限允许；该字段进入 policy digest 与 Ready 凭据链 |
| A5 | 有界 JSON 解析（20-r1 m8/Blocking #3） | `approval_policy` 原始 JSON >1 MiB、嵌套深度 >32、节点数 >50000 → validate 拒绝 `invalid_category_content` details `bounds_exceeded`；未知顶层/嵌套字段与重复键拒绝；非标量/不可哈希 ID 不崩溃并结构化拒绝 |
| B5 | 幂等域（P2-1） | 同 key 同内生 fingerprint 跨重启重放原响应且不重复落业务审计/转换；同 key 不同内容 → `idempotency_conflict` + 审计；跨租户/跨主体同 key 不命中；查重先于 gate；调用方提供 fingerprint 字段被 `deny_unknown_fields` 拒绝；保留策略与并发首次请求原子裁决有回归 |
| B1 | grant 签发子集 | scope 含 `requires_approval`/`denied`/未声明项 → 签发拒绝 `undeclared`/`disabled`，留审计 |
| B2 | commit 兑换原子性 | 正常 commit 后 grant=`redeemed` 且绑定新 `attempt_id`/epoch；commit 持久化失败回滚：grant 仍 `issued`、迁移不前移、无部分生效 |
| B3 | 过期/撤销兑换 | `issued→expired` 后 commit → `grant_expired` 拒绝 + 审计；`issued→revoked` → `grant_revoked`；重复 commit 幂等重放不二次兑换 |
| B4 | 凭据绑定 | Ready/commit 凭据绑定 `policy_version + policy_digest + grant_id/grant_version`；跨迁移/跨 epoch 复用 grant 或交付旧 digest 被拒并审计 |
| C1 | 范围内自动通过 | 有效 grant 覆盖的 `fs_write`/terminal 请求 0 人工自动通过，只选 `allow_once`，事件/审计链（`approval_requested`/`auto_approved`/`grant_redeemed`）完整，副作用落地 |
| C2 | provider-kind 精确集与歧义 | 精确接受集 `{allow_once,allow_always,reject_once,reject_always}` + 唯一非空 `option_id` + 恰一个 `allow_once` 才自动；未知/缺失 kind、多个/零个 `allow_once`、仅 `allow_always`/reject、重复 `option_id` 均不自动批准并落对应审计原因，进入 `WaitingApproval` 排队，不产生副作用；已知 reject/no-op 并存且恰一个 `allow_once` 可自动 |
| C3 | 执行租约 begin/撤销顺序与 settle 例外 | 撤销/收紧/过期先提交 → `begin` 必拒（`lease_revoked`/`lease_expired`/`fence_mismatch`），Runner 不获得 `active`、无副作用开始、拒绝落审计；`begin` 后撤销 → 租约为 outstanding decision，撤销递增 `current_fence` 使新 `begin`/新授权仍被拒；该 `active` 租约以不可变 `lease.fence_token` 调 `settle` 必须成功并转 `draining→drained`（非 `active` 或错误 fence 的 settle 拒绝）；不声称撤回/排空直到 settle 或超时转未知效果复核 |
| C4 | fail-closed profile 准入 | profile 缺 `execution_gate.lease_begin_required=true`/适配器不支持/无同步 pre-effect 钩子 → 不启用自动授权，请求排队或拒绝并审计 `lease_begin_unsupported`，绝不本地复核降级；人工 allow 作答同样须 lease begin |
| D1 | 范围外排队 | 策略声明为 `requires_approval` 的请求 → `WaitingApproval`（运行期状态，不是迁移 phase、不是失败）；无副作用派发；重启 Controller/Runner 后队列仍在 |
| D2 | 离线/过期 | 客户端离线期间保持 pending；到达 `expires_at` 自动关单、不自动批准、不执行工具、落审计 |
| E1 | 迟到作答 | 过期后作答 `expired`；撤销后作答 `revoked`；旧 epoch `stale_epoch`；旧 attempt `stale_attempt`；旧 grant_version `stale_grant_version`；策略变更 `fingerprint_changed`；跨租户不可见 |
| E2 | 多选项保真 | 多选项 provider 选项集合原样保存；作答按 `option_id` 映射；不得压缩为单一 allow/deny |
| E3 | 策略收紧运行期裁决 | 收紧后未兑换 grant 自动 `revoked`，已兑换 grant 下次自动请求按矩阵拒绝/排队；旧版本待决作答被拒；拒绝全落审计 |
| F1 | 秘密与边界 | 审批 DTO/事件/审计不含秘密值；`requested_host_invoke` 申请 4 条 `mutation=true` 任一 → 422 `host_invoke_gated`；读路径仍可用 |
| E4 | 显式策略拒绝结构化区分（20-r1 m10） | 命中 `denied` 项：顶层 `disabled` + details `{policy_denied:true, denial_kind:"policy_denied", matched_rule, policy_version, policy_digest}` 并落审计；通用任务禁用：`{policy_denied:false, denial_kind:"disabled"}`；二者可机器区分 |
| F2 | C 条件纪律 | 预授予范围内审批 0 人工通过并有审计链；整夜仅排队不被记录为 C 条件通过 |
| G1 | 并发排序与变异验证（Blocking #1，AGENTS 6–8） | 16 线程 × 1200 轮并发 revoke/tighten/expire 与 `lease.begin` 压测：不变式「撤销提交后无旧 fence begin 成功；无副作用在未获 active 时开始」零违反；并发 `begin`/撤销/`settle` 竞态下：撤销先提交则 begin 拒绝，begin 先提交则撤销后该 active 租约以不可变 `lease.fence_token` settle 必成功并能排空屏障、且同轮新 begin/新租约仍全拒；改回 check-then-act/无原子串行、允许撤销后 begin、或拒绝旧 fence settle 的旧实现（变异）必须使该回归失败（记录变异验证）；flock/权威存储持锁者不得 unlink 锁文件（若用 flock） |
| G2 | fence 单调与 settle 例外 | 每次撤销/收紧/过期/切换递增 `current_fence`；旧 fence 的 `begin`/新授权裁决/租约签发/事件一律 `fence_mismatch`；**唯一例外**：`active` 租约以不可变 `lease.fence_token` 调 `settle` 成功（只记录结果并释放屏障，不授予新执行；`current_fence` 已推进也不拒；`lease.fence_token` 由 `begin` 等式按构造等于 begin 时 fence）；非 `active` 租约 settle、或 `fence_token != lease.fence_token` 的 settle 拒绝并审计；active 租约不可直接转 revoked；非法状态转换拒绝并审计；变异测试：把 settle 也强制校验 `current_fence`（20-r2 前矛盾实现）必须使 G1/G3 回归失败 |
| G3 | active outstanding 屏障 | begin 先于撤销时屏障 `draining` 直至该 active 租约以不可变 `lease.fence_token` settle→`drained`（即使撤销已推进 `current_fence`）或超时→`unknown_effect_escalated` 并生成未知效果复核（docs/01 §7）；draining 时对外不得声称撤销完成/已排空；崩溃重启恢复屏障 |
| G4 | TTL 与过期竞态 | `issued` 租约到期 `begin` 拒绝 `lease_expired`；`active` 租约超时不能当成未执行，必须转未知效果复核；grant 过期/撤销时同事务撤销 issued 租约并递增 fence |
| G5 | Runner 崩溃/重启与结算幂等 | active 租约在 Runner 重启后不基于本地内存重建；未 settle 到期转未知效果复核；重复 settle 幂等（同 lease/同 fingerprint 返回原结果；同 lease 不同 `settlement` 冲突拒绝）；并发重复 settle × 撤销 × 超时竞态回归（16 线程 × 1200 轮，含变异）：不得双结算、不得在 settle 后复活 `begin`/新授权，超时与 settle 竞争恰一终态、已 settle 不升级未知效果；把 settle 改为要求 `current_fence` 的变异必须使「begin 先、撤销后、settle 成功排空」用例失败 |
| G6 | 人工作答/租约绑定 | 人工作答接受事务签发的 lease 绑定所选 option、当前 attempt/epoch/fence 与 policy digest；apply 前必须 begin；旧 epoch/attempt/fence 或撤销后作答被拒并审计 |

---

## 9. 与锚点对齐自查

| 检查项 | 结论 | 依据 |
|---|---|---|
| docs/14 §3 policy 随包、pre-commit grant、排队兜底三语义 | 全部覆盖，补充可执行 schema/校验/状态表 | §3–§6 |
| docs/14 §3 grant 绑定 `migration_id+policy dig+expires`，commit 兑换绑 attempt | 一致；权威签发点明确在 validate 进入 `Ready` 后、commit 前（「变更/明确」） | §4.1–§4.3 |
| docs/14 §3 grant 状态 `issued→redeemed/expired/revoked` | 一致；补充 `redeemed→revoked/expired` 对后续请求生效（「新增/明确」），对齐 #111 下一次调用生效 | §4.1、§4.5 |
| docs/14 §3 策略版本收紧不可放宽；旧 grant/迟到答案拒绝 | 一致；收紧原子递增版本并撤销旧 grant | §3.3、§3.4、§5 |
| docs/02 §7 审批 DTO 不含秘密、多选项不压缩、离线不自动批准、迁移不携带 responder、旧批准重验 | 一致 | §2、§4.4、§6、§7.2 |
| docs/01 §5.2 policy 类目（工具/路径/网络/资源/审批范围） | 一致；如实说明 §5.2 是状态包类目而非完整审批章 | 文首核对、§3.1 |
| #111 闸门 state 枚举与拒因 | 复用 5 态 + 6 拒因命名/语义（顶层不扩张枚举）；前置条件 disabled/undeclared 顺序一致；显式策略 denied 以结构化 details `policy_denied` 区分；过期归类 pending/not_approved，作答/兑换保留具体 reason | §5.1–§5.4 |
| #111 兜底记录/拒因审计 | 采用：拒绝全落审计、持久拒因记录；不把单进程内 `APPROVAL_GATE` 当作跨进程等价物 | §5.1、§5.2 |
| 运行期撤销/执行 TOCTOU（#111 等价声明） | **不宣称与 #111 等价**；净新增 §4.6 执行租约/fencing/begin 原子排序/撤销屏障与 fail-closed profile 准入；settle 例外已显式定义（不可变 `lease.fence_token`，由 begin 等式按构造等于 begin 时 fence；不授予新执行），撤销后 begin 仍拒；**Controller 侧已实现并测试**（`approval.rs`/`execution.rs`/`daemon.rs`，G1–G6 回归含 16×1200 并发与 3 项变异验证），**Runner toolhost 尚未接线到 Controller 审批/租约路由**，默认未注册 profile fail-closed `lease_begin_supported=false`；不将 Controller 测试通过表述为 Runner 端到端强制已生效，详见 docs/19 | §1、§4.4、§4.6、§8、§12、docs/19 |
| provider-kind 精确集与歧义 | 已知集 `{allow_once,allow_always,reject_once,reject_always}`，恰一个 `allow_once`+唯一 option_id 才自动；未知/缺失/多个/仅 allow_always/reject 不自动；不选 allow_always | §2 5a、§4.4、§5.2 |
| grant TTL 强制上限 | `grant_policy.max_ttl_seconds` 必填整数 `1..28800`，进 digest/Ready 链；签发超限 `grant_ttl_exceeds_bound` | §3.1、§3.3、§4.1、§4.2 |
| 幂等域（P2-1） | 键空间含租户/主体/操作/资源；内生 fingerprint；查重先于 gate；冲突审计；跨重启与保留策略；禁并行迁移 | §4.1a、§6、§8 B5 |
| 有界输入 | approval_policy 1 MiB/深度 32/节点 50000、拒未知键/重复键/非标量 ID | §3.3、§8 A5 |
| #110 指纹+fail-closed+版本重审形态 | 采用为 policy digest + 版本单调 + fail-closed；不复用插件对象 | §3、§7.2 |
| EvoPlugin-Spec PR#9 §6.7 / PR#10 授权面边界 | 明确分离；`mutation=true` 4 条未开放不阻塞 M1，且不被打开发；validate 拒绝 `host_invoke_gated` | §7 |
| 既有实现差距如实标注 | 已列：policy 正文缺失、digest 未重算、无 grant、answer 缺 revoked/current grant 校验、Runner AutoApprove 本地模式待替换 | §1、§5、§9 |
| 设计轮零产品代码改动 | rev 7 设计轮满足（当时仅文档修订与 docs/18 探针脚本/白名单草案）；当前 M1 实跑实施另行提交 Controller/protocol 改动与测试，见 docs/19 | git diff 核对（docs/19） |
| 20-r1 Owner 追认项 | 已列 §10 待 Owner 追认清单（P1-1/P2-1 等）；不静默生效 | §10、§11 |

---

## 10. 待 Owner 追认清单（20-r1 要求，标记「待 Owner 追认」）

下列事项是本轮为闭合 20-r1 审核而采用的设计/默认值，属于净新增能力或需 Owner 明确追认的实施范围；在追认前它们以本文明示的 fail-closed 默认形式约束实现（不静默放宽、不宣称未实现的能力已生效）：

| ID | 事项 | 本文当前默认（已写入） | 追认状态 |
|---|---|---|---|
| P1-1 | 执行租约 / fencing / 撤销屏障方案（20-r1 Blocking #1；20-r2 补 settle 例外） | Controller 签发 `ExecutionLease` + 单调 `fence_token`；所有 allow 决定（自动 + 人工）执行前经 `lease.begin` 原子排序；`begin` 成功要求租约不可变 `fence_token == current_fence`，撤销推进 `current_fence` 后 active 租约仍以此 `lease.fence_token` 结算报告结果并释放屏障（不授予新执行/新 begin 仍拒）；撤销屏障等待 settle/超时转未知效果复核；profile 无 pre-effect 钩子 fail-closed；新增 lease 路由与并发回归 G1–G6。实现属净新增、范围较大，需 Owner 追认方案与实现计划 | **待 Owner 追认** |
| P2-1 | 幂等域作用域与保留策略（AGENTS #12） | 键空间 `(tenant_id, authenticated_principal_id, operation, resource_scope, idempotency_key)`；内生 fingerprint；查重先于 gate；冲突 `idempotency_conflict`；保留至迁移终态后至少 30 天；跨重启持久；并发首次请求原子裁决；禁并行迁移。保留期具体天数与清理策略需 Owner 追认 | **待 Owner 追认** |
| P1-2 | 人工作答 allow 也经执行租约 begin（docs/02 §11.4） | §4.4 第 6 条 + §5.3 第 10 步把人工 allow 作答纳入 lease begin/settle 与撤销屏障；扩大租约适用面，需 Owner 追认 | **待 Owner 追认** |
| P1-3 | 新增控制面路由 | grant 签发/撤销与 `leases/{id}/begin|settle`、`barrier` 查询路由（§4.2、§4.6）；最终路由名/线类型在 M1 E2/E6 实现评审定稿，需 Owner 追认接线范围 | **待 Owner 追认** |
| P3-1 | provider-kind 精确接受集与歧义规则（20-r1 Major #6） | `{allow_once, allow_always, reject_once, reject_always}` + 唯一 `option_id` + 恰一个 `allow_once`；未知/缺失/多个/仅 allow_always/reject 不自动并排队审计；不选 `allow_always` | **待 Owner 追认** |
| P3-2 | 显式策略 `denied` 结构化 details（20-r1 Minor #10） | 顶层保持 `disabled`（#111 枚举不扩张），details 增加 `policy_denied/denial_kind/matched_rule/policy_version/policy_digest` 区分一般禁用；需 Owner 确认外部消费方契约 | **待 Owner 追认** |
| P3-3 | 证据容器外交付与 Attestation 口径（20-r1 Major #5，详见 docs/18） | 证据须容器外收集/交付、Owner 对原始日志摘要 attest；`deny_proxy_env` 为自观测项豁免外部拒绝事件证据；需 Owner 追认交付流程与豁免 | **待 Owner 追认** |
| P3-4 | grant TTL 硬上限数值 28800 秒（20-r1 Minor #9） | 已设为强制数值上限（非开放建议）；值 28800s 作为 M1 默认硬上限，若 Owner 需要不同组织上限应通过策略上限收紧；本项作为已采用的 M1 数值请 Owner 追认记录 | **待 Owner 追认（已强制生效，非开放项）** |

说明：`grant_policy.max_ttl_seconds` 的必填性与 `1..28800` 校验（§3.1/§3.3）已作为强制设计生效，不存在「待 Owner 确认上限是否存在」的开放建议；上面仅记录具体数值 28800s 的追认纪要。

## 11. 20-r1 复核修订对照表

复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7940575111`（20-r1，verdict RequestChanges）。逐项落实位置（脚本/白名单文档见 docs/18）：

| 复核项 | 级别 | 本轮修订 | 位置 |
|---|---|---|---|
| #1 运行期撤销/执行 TOCTOU 未闭合，「#111 等价」失实 | Blocking | 撤回等价宣称；新增 Controller `ExecutionLease` + 单调 `fence_token` + `issued→active` 原子 begin/撤销排序 + outstanding decision 撤销屏障 + 超时未知效果复核 + profile fail-closed + 人工 allow 同路径；新增 G1–G6 并发/变异验收；列为 P1-1 待 Owner 追认 | §0、§1、§2（术语/不变量 8–9）、§4.4、§4.5、§4.6、§5.3、§8 C3–C4/G1–G6、§9、§10 P1-1/P1-2 |
| #2 Resolver 集合等值审计（多余 resolver 必须失败 + 回归） | Blocking | docs/18 改为精确集合相等（规范化 `/etc/resolv.conf` 实际 nameserver 集合 == 配置 DNS allowlist hosts 集合，多/少均 fail）；`probe_egress.py` `evaluate_run` 精确比较并输出 extra/missing；自测含多余/缺失 resolver 回归 | docs/18 rev 2；`experiments/m1/egress-whitelist/probe_egress.py`（`evaluate_run`） |
| #3 不可信 JSON 有界（字节/深度/节点 + 不可哈希 ID + 三类回归） | Blocking | docs/17 §3.3 与 docs/18 探针输入设 1 MiB/深度 32/节点 50000 上限；`probe_egress.py` 有界读取、字符串感知深度预扫、重复键拒绝、迭代节点计数、标量 ID 校验先于集合/字典插入、捕获 `ValueError/RecursionError/TypeError/MemoryError` 退出 64；自测覆盖三类恶意输入 | §3.3、§8 A5；docs/18；probe_egress.py 自测 |
| #4 绕过面清单补全（反向 DNS rebinding、UDP/QUIC 443、任意非白名单 DNS/DoH、代理环境变量/透明代理、ICMP 默认拒绝） | Major | docs/18 新增 D13–D19 用例（共 24 deny 用例）；脚本新增 `deny_tls_rebind`、`deny_udp`、`deny_icmp`、`deny_proxy_env` 探针与配置校验；透明代理/DNS 隧道/ICMPv6/内容层等无法在本探针闭合的项明确列为 residual risk（不宣称已覆盖） | docs/18 rev 2；whitelist JSON（24 deny，digest 更新）；probe_egress.py |
| #5 证据防伪造（认证/哈希、脚本 SHA-256 入报告与归档、时间窗绑定探针运行、容器外交付或 Owner attestation 原始日志摘录） | Major | 证据 schema v2（当轮；rev 5 起 schema v3，见 §15）：顶层/事件/窗口/delivery 精确键集（拒未知键）；`probe_script_sha256` 入报告/归档，归档含脚本副本、原始证据、摘要；事件时间戳在探针窗口内、窗口覆盖探针运行、`attested_at >= window_end`；容器外收集/交付字段 + Owner attestation；原始日志摘录摘要校验；`deny_proxy_env` 自观测豁免 | docs/18 rev 2；probe_egress.py（`EVIDENCE_SCHEMA_VERSION=2`、`validate_evidence`、self-test） |
| #6 grant 条件歧义（G1–G6 混用）+ provider-kind 精确集合 | Major | §5.2 条件 7 改为显式运行期绑定字段（state=redeemed、attempt/epoch、policy digest、grant_version、未撤销、过期、scope 覆盖）；§4.4 给出精确 kind 集与唯一 `allow_once`/唯一 option_id 规则及失败审计原因；不选 `allow_always` | §2 5a、§4.4、§5.2、§8 C2、§10 P3-1 |
| #7 `probe_allow_tls_http()` 未按条目 `tls_min_version`（硬编码 1.2，TLS1.3-only profile 假通过） | Minor | 白名单每条 TLS 条目 `tls_min_version ∈ {TLSv1.2,TLSv1.3}`；`probe_allow_tls_http` 按条目设置 SSLContext 最低版本并校验协商版本满足最低要求；配置校验强制该字段；自测含 TLS 版本枚举/最低版本比较分支；rev 5 起精确 allowlist 基线将 E1/E2 钉死 `TLSv1.2`，改动需同步更新代码基线并重审（见 §15） | docs/18；whitelist JSON；probe_egress.py（`_allowlist_tls_min_version`、`_tls_version_meets`、self-test） |
| #8 证据顶层/事件/窗口对象未知键 | Minor | schema v2（当轮；rev 5 起 schema v3，见 §15）定义精确键集：顶层/事件/窗口/delivery 多余或缺失键均 reject；`precheck_evidence_input` 畸形类型退出 64；自测覆盖未知键回归 | docs/18；probe_egress.py（`EVIDENCE_TOP_KEYS`、`EVENT_KEYS`、`WINDOW_AUDIT_KEYS`、`DELIVERY_KEYS`、self-test） |
| #9 grant 过期上限强制数值（移除开放建议/Owner 确认） | Minor | §3.1 `grant_policy.max_ttl_seconds` 必填整数 `1..28800`；§3.3 validate 校验 `grant_policy_invalid`；§4.1/§4.2 签发超限 `grant_ttl_exceeds_bound`；移除「建议/owner 审阅时确认」开放表述；入 digest/Ready 链；§10 仅作数值追认纪要 | §3.1、§3.3、§4.1、§4.2、§8 A4、§10 P3-4 |
| #10 显式策略拒绝结构化 detail `policy_denied` | Minor | 顶层保持 `disabled`（#111 枚举）；details 增 `{policy_denied:true, denial_kind:"policy_denied", matched_rule, policy_version, policy_digest}`；与一般禁用 `{policy_denied:false, denial_kind:"disabled"}` 及 undeclared 区分，落审计/事件；新增 E4 验收 | §5.1、§5.2、§8 E4、§10 P3-2 |
| Owner 追认清单（P1-1、P2-1 等） | Owner | 新增 §10「待 Owner 追认清单」条目表（P1-1 租约方案、P2-1 幂等域、P1-2/P1-3/P3-1..P3-4） | §10 |

注：任务简报写「Minor×7」，实读 20-r1 评论（`gh api repos/c2j/EvoRemote/issues/comments/7940575111`）实际列出 Minor #7–#10 共 4 项；本表按评论原文逐项覆盖（另含 Blocking #2/#3 对应的 docs/18 脚本项与 Owner 追认项）。

## 12. 20-r2 复核修订对照表

复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7941828990`（20-r2 focused review，verdict RequestChanges）。逐项落实：

| 复核项 | 级别 | 本轮修订 | 位置 |
|---|---|---|---|
| #1 执行租约 fence 语义自相矛盾：撤销递增 `current_fence` 后 active 租约的 settle 按旧规则被 `fence_mismatch` 拒绝，屏障只能靠超时 | Blocking | 显式 **settle 例外**（20-r3 术语统一：删除 `begun_fence_token`，统一为不可变 `lease.fence_token`；`begin` 成功要求 `lease.fence_token == current_fence`，故其按构造等于 begin 时 fence）；`active` 租约以 `lease.fence_token` 调 `settle` 成功（即使 `current_fence` 已推进），仅报告 `applied/not_applied/unknown` 并释放撤销屏障；`begin`/新授权/新租约/事件仍对旧 fence 拒绝；非 active 或错误 fence 的 settle 拒绝；重复 settle 走幂等域。G1/G2/G3/G5 更新并新增并发 × 变异回归（含把 settle 改回强制 `current_fence` 的变异必须检出） | §0、§2（术语）、§4.5、§4.6、§5.3、§8 C3/G1/G2/G3/G5、§10 P1-1 |
| #2 证据门可无需校验原始证据归档即 PASS：`--raw-evidence-file` 可选且缺失 observed hash 被接受 | Blocking | `probe_egress.py`：live 模式提供 `--evidence-file` 时必须同时给 `--raw-evidence-file`（缺失退出 64）；`validate_evidence` 在 `observed_raw_evidence_sha256 is None` 时直接判 FAIL（fail-closed），哈希不等仍 FAIL；保留哈希不匹配回归并新增「无原始归档」缺失回归与 CLI 退出 64 回归；docs/18 命令/判定/退出码同步更新 | docs/18 §3.2/§3.3/§3.4/§5；`probe_egress.py`（`validate_evidence`、`main`、self-test） |
| 非阻塞：`--print-digest` 对结构非法配置也输出摘要并 exit 0 | Non-blocking | `--print-digest` 先执行结构校验（忽略声明摘要相等检查以保留「改配置后重算」工作流），结构非法（未知键/不可哈希 ID 等）退出 64；自测覆盖 | docs/18 §3.4/§5；`probe_egress.py`（`validate_config(check_digest=...)`、`main`） |
| 非阻塞：`attested_at_unix_ms >= window_end` 允许任意未来时间 | Non-blocking | 20-r2 曾加入 7 天相对延迟上限；**20-r3 按 Blocking #1 已删除该相对自证规则**，改为绑定实时 probe run 与当前时钟的真实时间界（`window_*` 距 probe 窗口 ±300000 ms、`attested_at`/`window_end` 不得超过 `now + 300000 ms`），详见 §13 | docs/18 §3.2；`probe_egress.py` |
| 非阻塞：每事件 `raw_excerpt_sha256` 无法与原始归档切片自动比对 | Non-blocking | 明确披露：脚本只验证格式/存在；Owner attestation 必须覆盖逐事件摘录与原始归档一致性，原始归档审查为强制步骤，不宣称脚本自动完成切片匹配 | docs/18 §2.3、§3.2、§3.3 |

---

## 13. 20-r3 复核修订对照表

复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7943962500`（20-r3 focused review，verdict RequestChanges：3 Blocking + 3 Major + 3 Minor）。Owner 全盘采纳，逐项落实如下（本轮 PR#20 保持 OPEN 呈 Owner 追认；未合并、未实施产品代码）：

| # | 20-r3 审核项 | 级别 | 处置 | 落点 |
|---|---|---|---|---|
| #1 证据窗口可跨 1970–2096 自证/跨 profile 重放，未绑定真实时钟与配置基线 | Blocking | 证据 schema v2（当轮；rev 5 起 schema v3，见 §15）顶层新增必需 `policy_digest`/`config_sha256` 并与配置重算摘要、原始配置文件 SHA-256 比对（缺失期望值 fail-closed）；窗口绑定实时 probe run（覆盖 probe_window 且 `window_start >= probe_start - 300000 ms`、`window_end <= probe_end + 300000 ms`、`window_end <= now + 300000 ms`）；`attested_at >= window_end` 且 `attested_at <= now + 300000 ms`；删除 7 天 `MAX_ATTESTATION_LATENCY_MS`/604800000 相对自证上限；自测覆盖移窗/未来窗/未来 attestation/错误摘要与配置 SHA | docs/18 rev 3；`probe_egress.py`（`validate_evidence`、`evaluate_run`、`_self_test`） |
| #2 deny 探针将 DNS 解析失败/超时/无路由判为合规 | Blocking | `probe_deny_tcp` 输出 `rejected_reason` + `inconclusive`：`socket.gaierror`/DNS 失败、超时、无路由（ENETUNREACH/EHOSTUNREACH 等）、通用 connect error 均 `inconclusive=true`、`probe_rejected=false` → `evaluate_run` 明确 FAIL；仅 `connection_refused` 等可证明拒绝判合规，连接成功判违规；`deny_plaintext_http`/`deny_udp_dns`/`deny_udp`/`deny_tls_*`/`deny_icmp`/`deny_proxy_env` 同样输出理由与不确定分类；docs/18 对全部 deny 探针扩展 D14 诚实注记（外部执法点证据仍是必须） | docs/18 §2/§3.1/§3.3；`probe_egress.py`（`_classify_connect_error`、各 `probe_deny_*`、`evaluate_run`、`_self_test`） |
| #3 基线可被裁剪/放宽（公共 resolver、删 D 用例）仍 exit 0 | Blocking | allowlist `protocol=dns` 主机必须是 loopback/10/8/172.16/12/192.168/16/::1/fc00::/7 内的 IP 字面量（公共 resolver 拒绝）；配置校验强制 `REQUIRED_ALLOW_KIND_COUNTS`（dns≥2、allow_tls_http≥2）与 `REQUIRED_DENY_KIND_COUNTS`（deny_tcp≥15 等 D1–D19 类别最小值），裁剪即退出 64；新增 `--expect-policy-digest` 与 `--expect-config-sha256`（接受 `sha256:` 前缀）在任何命令/实时运行前校验，失配或格式错误退出 64；自测覆盖裁剪/公共 DNS/钉死匹配与失配 | docs/18 §3.2/§3.4/§4；`probe_egress.py`（`validate_config`、`validate_expected_pin_formats`、`config_pin_errors`、`main`、`_self_test`） |
| #4 `collector_host` 仅精确字符串比较，FQDN/短名/大小写可绕过；需说明非自证机制 | Major | 新增 `normalize_hostname`/`hostnames_equal`（去空白、小写、去尾点；短名与对应 FQDN 首标签视为同名；两个不同 FQDN 即使首标签相同也不等同）；`validate_evidence` 按规范化比较拒绝 probe 容器同名；docs/18 明确 `owner_attestation` 仍由 Owner 追认、`external_signature` 为独立核验路径，脚本不替代独立核验 | docs/18 §3.2/§3.3；`probe_egress.py`（`normalize_hostname`、`hostnames_equal`、`validate_evidence`、`_self_test`） |
| #5 `summary_denied_count_delta` 非必需，缺失可绕过汇总证据检查 | Major | `summary_denied_count_delta` 纳入 `EVIDENCE_REQUIRED_TOP_KEYS`（与全部顶层键等同必需）；仍要求整数 ≥ 需证据 deny 用例数；自测覆盖缺失与过小 | docs/18 §3.2；`probe_egress.py`（`EVIDENCE_REQUIRED_TOP_KEYS`、`validate_evidence`、`_self_test`） |
| #6 docs/17 §2 `begun_fence_token` 与不可变 fence 语义自相矛盾/冗余 | Major | 删除 `begun_fence_token`，统一为不可变 `lease.fence_token`：`begin` 成功要求 `lease.fence_token == attempt.current_fence`，故 active 租约该字段按构造等于 begin 时 fence；settle 仍以 `lease.fence_token` 校验（保留撤销后结算例外），状态表/路由/G1–G3 同步更新；不涉及产品代码实现 | docs/17 §0/§2/§4.5/§4.6/§8/§9/§10/§12；本表 |
| #7 PR#20 描述仍为 rev1 统计（脚本行数、diff 规模、self-test 数） | Minor | 已用 `gh pr edit 20` 刷新为 rev3 实际统计、9 项修单处置与自测/摘要信息；PR 保持 OPEN 不合并 | PR#20 描述 |
| #8 `_is_safe_token` 接受 `0.0.0.0`、`::`、`..` 等非法形状 | Minor | `_is_safe_token` 解析 IP 字面量（拒绝 unspecified 与 IPv4-mapped IPv6）或校验主机名标签（禁止空标签/`..`/首尾点/首尾连字符/标签>63/非法字符/方括号误用）；自测覆盖拒绝与合法样例 | `probe_egress.py`（`_is_safe_token`、`_self_test`） |
| #9 `script_sha256` 读文件 OSError 返回 null 仍可能 PASS | Minor | `script_sha256` 读失败抛 `ScriptHashError`；`evaluate_run` 捕获后记录错误并将 overall 置 fail（报告仅在 fail 时可为 null）；`--print-script-hash` 非零退出并打印 `SCRIPT ERROR`；自测覆盖直接抛错、evaluate fail-closed 与 CLI 失败 | `probe_egress.py`（`ScriptHashError`、`script_sha256`、`evaluate_run`、`main`、`_self_test`） |

**结论**：以上 9 项修订不改动 product code / 线类型；PR#20 维持 `docs/17 §10` 的 Owner 追认状态，不得自行合并。20-r3-recheck 复核结果与 rev 4 处置见 §14；PR#20 保持 OPEN 待 Owner ratification。

---

## 14. 20-r3-recheck 复核修订对照表

复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7945566389`（20-r3-recheck，verdict RequestChanges；PR#20 保持 OPEN 待 Owner ratification，未合并）。逐项落实（rev 4；不改动 product code / 线类型）：

| # | 20-r3-recheck 审核项 | 级别 | 处置 | 落点 |
|---|---|---|---|---|
| #1 Blocking-3 残留：config 删除 E3 DNS allowlist 仍过 `--validate-config`/`--print-digest`（即使 pin 匹配）；D18/D19 换同 kind 用例仍保持计数 | Blocking | `validate_config` 强制代码内硬编码、不可配置的基线：`REQUIRED_ALLOWLIST_PROTOCOL_COUNTS={"dns":1,"tls":2}`、`REQUIRED_ALLOW_CASE_SPECS`（A1a/A1b/A2/A3 逐 ID/kind/host/port/sni）、`REQUIRED_DENY_CASE_SPECS`（D1–D19 逐 ID/kind/host/port 或 connect_host/sni）；保留原有 kind 计数。缺 E3 DNS allowlist、删/换 D18/D19 ID、保留 ID 改目标或删换 A 用例均报错并退出 64（`--validate-config`/`--print-digest`/live 均执行），即使重算 `policy_digest` 且两枚 pin 匹配；自测覆盖直接与 CLI 匹配 pin 负例 | docs/18 §0/§2.1/§3.2/§3.4/§5.1/§5.2；`probe_egress.py`（硬编码基线常量、`validate_config`、`_self_test`） |
| #2 pin 失配检查未贯穿：`--self-test`/`--print-script-hash` 在 pin 失配时仍 exit 0 | Major | 所有带 pin 语义命令统一退出 64：`--print-script-hash`/`--self-test` 提供 `--expect-*` 时先经 `load_config_for_pin_gate` 加载校验配置并比较 `config_pin_errors`（格式错误仍前置 64）；失配/格式错误均 64；无 pin 时行为不变；自测覆盖匹配/失配/altered-valid 配置 | docs/18 §0/§2.1/§3.2/§3.4/§5.1/§5.2；`probe_egress.py`（`load_config_for_pin_gate`、`main`、`_self_test`） |
| #3 证据工作流时序矛盾：live evidence-before-probe 与 post-probe attestation 不可同时满足 | Major（Mars 前 operational） | 改为两阶段：阶段 1 `--probe-only --json-out probe_phase.json` 只执行探针并保存真实 `probe_window_start/end`（成功为 `pending_evidence` exit 0，失败 `probe_fail` exit 2；不接受证据、必须给 `--json-out`）；阶段 2 在 probe 后由容器外采集证据并 Owner attest，`--evaluate-report probe_phase.json --evidence-file ... --raw-evidence-file ...` 校验 phase 报告 schema/脚本哈希/配置摘要/config SHA/profile 兼容性后，以保存的 probe 窗口与 probe hostname/resolvers、评估时 `now_ms` 调用 `evaluate_run`（证据窗口绑定 probe 起止、`attested_at ∈ [window_end, now + 300000]`）；旧单次 live 模式退出 64；自测覆盖 phase 2 post-probe PASS、单次拒绝、phase 报告脚本哈希失配/畸形拒绝 | docs/18 §0/§3.1/§3.2/§3.3/§3.4/§5.1/§5.2/§5.3；`probe_egress.py`（`PROBE_REPORT_KEYS`、`precheck_probe_report`、`build_probe_phase_report`、`main`、`_self_test`） |
| #4 PR#20 描述含陈旧 push/引用状态表述 | Major | 用 `gh pr edit 20` 刷新 PR 描述并同步 docs/17、docs/18；从 rev 6 起推送状态与远端引用不写死在文档，动态查询 `git ls-remote`/`gh pr view`（见 §15/§16） | PR#20 描述 |
| #5 方括号误用：`_is_safe_token("[127.0.0.1]")` 返回 True，与 docs/18 声明不符 | Minor | `_is_safe_token` 仅允许成对 `[...]` 包裹 IPv6 字面量；方括号 IPv4（如 `[127.0.0.1]`/`[10.0.0.1]`）与不配对括号拒绝；自测覆盖 | docs/18 §0/§5.1/§5.2；`probe_egress.py`（`_is_safe_token`、`_self_test`） |
| #6 `probe_deny_udp_dns()` 在 try 外创建 socket，IPv6/locale `OSError` 会抛出而非 inconclusive | Minor | `socket.socket(...)` 与 `settimeout` 移入 try，创建失败由 `except OSError` 经 `_classify_connect_error` 归 `connect_error` 且 `inconclusive=true`、`probe_rejected=false`；`sock` 仅在创建成功后关闭；自测 monkeypatch socket 创建失败覆盖 | docs/18 §2.2/§5.1/§5.2；`probe_egress.py`（`probe_deny_udp_dns`、`_self_test`） |

**结论**：rev 4 修复不改动 product code / 线类型；PR#20 保持 OPEN 待 Owner ratification（不得合并）；修订提交至在途分支，push/合并按 Coordinator/Owner 流程执行；待 Coordinator 安排 20-r4 增量复核。

---

## 15. 20-r4 修订对照（rev 5；RequestChanges）

复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7946009070`（20-r4；verdict RequestChanges：2 Blocking + 1 Minor）。本轮不改动 product code / 线类型；rev 5 时 `whitelist.m1-isolated.json` 未改（4 allow + 24 deny；当时 `policy_digest=sha256:7dff06a926fb942b56e5b6aedbb8c46f80b549d10682e5e4ea060f450417cd64`、`config_sha256=6889bb42fdb7f90317442eb349336b27880237832714d14d2960635e643ff4b1`；rev 6 因 E3 purpose 更新摘要见 §16）。

| 项 | 级别 | 处置 | 验证/文件 |
|---|---|---|---|
| B1 `--evaluate-report` 信任未绑定的 probe-phase 报告自由文本：伪造 1970 窗口（1000..2000）+ 匹配证据仍 rc=0 OVERALL=pass；旧诚实报告/证据可重放 | Blocking | ①**完整性绑定**：evidence schema 升至 v3，`delivery` 新增必需 `probe_phase_report_sha256`（`sha256:<64 hex>`）；阶段 2 读取保存报告文件的原始字节 SHA-256 并作为 `observed_probe_phase_report_sha256` 传入 `evaluate_run`/`validate_evidence`，缺失、格式非法、不匹配或未提供报告均 FAIL/fail-closed；②**新鲜度绑定**：`precheck_probe_report(report, now_ms)` 要求 probe 起止不早于最小合理纪元 `1577836800000`（2020-01-01T00:00:00Z）、窗口不晚于评估时 `now_ms`（拒绝 1970/未来窗）、`now_ms - window_end <= 3600000 ms`（最大年龄 1 小时）、窗口时长 `<= 3600000 ms`；`generated_at_utc` 必须为 `YYYY-MM-DDTHH:MM:SSZ` 且落在 `[probe_start - 60000, probe_end + 60000]`；③**结构/用例强校验**：phase 报告 `cases[]` 强制必需结果字段（`id/kind/passed/probe_rejected/inconclusive/rejected_reason`，布尔/空或非空字符串类型）并拒绝未知结果键；`validate_probe_report_cases` 要求报告 case 集合与配置 allow+deny 用例 ID 集合完全相等且 kind 一致（拒未知/多余/缺失/重复/最小伪造 case）；阶段 2 以同一次评估的 `evaluation_now_ms` 校验报告新鲜度与证据时钟；④回归：自测直接与 CLI 覆盖伪造 1970 报告+1970 证据 rc=64（非 PASS）、最小伪造 case 64、过期报告 64、未来窗/超长窗/generated_at 越界/未知 case 字段拒绝、多余/缺失/kind 不一致 case 拒绝、证据报告哈希缺失/格式/不匹配/缺报告 fail-closed、阶段 2 证据报告哈希失配 rc=2 | docs/17 §15；docs/18 §0/§3.2/§3.3/§5.1/§5.2；`probe_egress.py`（`EVIDENCE_SCHEMA_VERSION=3`、`PROBE_PHASE_*` 常量、`DELIVERY_KEYS`、`validate_evidence`、`evaluate_run`、`precheck_probe_report`、`validate_probe_report_cases`、`main`、`_self_test`） |
| B2 allowlist 可被扩增：追加 E4 `evil.example:443`（重算摘要且 pin 匹配）仍过 `--validate-config`；附加内部 DNS resolver 条目亦被接受；pin 只证配置未改不证配置正确 | Blocking | 代码内新增精确基线 `REQUIRED_ALLOWLIST_SPECS`：E1=`open.bigmodel.cn:443/tls/TLSv1.2/outbound`、E2=`github.com:443/tls/TLSv1.2/outbound`、E3=`127.0.0.11:53/dns/outbound`；`validate_config` 要求 allowlist 条目数精确等于 3、ID 集合精确等于 `{E1,E2,E3}`，拒绝任何额外/未知/替代条目（E4 等）并逐字段核对 host/port/protocol/tls_min_version/direction；即使重算 `policy_digest` 且两枚 `--expect-*` pin 匹配仍退出 64；E3 实际 Mars resolver 与 TLS 版本变更须同步修改代码基线、配置摘要/pin 与脚本哈希并重审，不能仅改配置；回归含 E4 `evil.example:443` 直接与 CLI 匹配 pin 拒绝、附加内部 DNS E4 拒绝、改写 E1 host/E2 port 拒绝 | docs/17 §15；docs/18 §0/§2.1/§3.2/§5.1/§5.2；`probe_egress.py`（`REQUIRED_ALLOWLIST_SPECS`、`validate_config`、`_self_test`） |
| M1 PR 描述与 docs 仍含陈旧 push/引用状态表述 | Minor | 用 `gh pr edit 20` 刷新 PR 描述并同步 docs/17、docs/18；更新 stats/脚本行数/脚本哈希/自测计数与 schema v3 口径；从 rev 6 起不在文档写死具体远端提交/推送状态，改为动态查询（§16） | PR#20 描述；docs/17；docs/18 |

**结论**：rev 5 修复不改动 product code / 线类型；rev 5 时 `whitelist.m1-isolated.json` 未改；PR#20 保持 OPEN 待 Owner ratification（不得合并）；修订提交至在途分支，push/合并按 Coordinator/Owner 流程执行；待 Coordinator 安排 20-r5 增量复核。

---

## 16. 20-r6 修订对照（五项 F1–F5；rev 6 实施 + rev 7 F4 文档补正）

复核来源：20-r6 Owner 亲审，RequestChanges，五项 **F1–F5**：F1（Blocking）/F2（Major）/F3（Major）/F4（Major，1 小时 `PROBE_PHASE_MAX_AGE_MS=3600000` 过期重跑成本）/F5（Minor）。rev 6 不改动 product code / 线类型，实施 F1、F2、F3、F5 并同步改动 `docs/17`、`docs/18`、`experiments/m1/egress-whitelist/probe_egress.py` 与 `experiments/m1/egress-whitelist/whitelist.m1-isolated.json`（E3 purpose 与摘要/pin 同步）；F4 原在 rev 6 对账中漏记，rev 7 按 20-r7 M1 仅以文档补齐 `docs/18` §4.3 并修正本表/头部/PR 描述为五项，不改 `probe_egress.py` 与 `whitelist.m1-isolated.json`（脚本哈希与 self-test 163/0 保持）。

| 项 | 级别 | 处置 | 验证/文件 |
|---|---|---|---|
| F1 `--evaluate-report` 无 live 观测；阶段 2 信任报告自报字段；`probe_phase_report_sha256` 嵌在同一份不可信 evidence 中，作者可凭空生成 `OVERALL=pass`/exit 0 而不执行网络/探针 | Blocking | 选定并实现方案 **(b) 阶段 2 活体环境重观测绑定**：新增 `observe_live_environment()` 读取 `hostname`/`platform`/`python`/`system_resolvers()`/`_present_proxy_env()`；probe-phase 报告 `environment` 精确五键新增 `proxy_env_present`；阶段 2 在兼容性校验后用 live 环境调用 `validate_probe_phase_environment()`，要求报告 environment 与 live 的 hostname/platform/python 精确一致、system_nameservers 规范化集合一致、proxy_env_present 一致且 live 代理变量必须为空，否则 `REPORT ERROR:` 退出 64；`evaluate_run` 改用 live resolvers/hostname 进行 resolver 精确集合与 `collector_host` 审计，不再使用报告自报环境。选型理由：方案 (a) 需脚本外可信哈希通道/签名密钥管理，当前单文件标准库脚本无 Owner 公钥信任根、CLI 传入期望哈希不构成可信通道；方案 (c) 仅改文档弱化 PASS 且需 Owner 单独追认；方案 (b) 在现有脚本内可实施并由对抗回归验证，同时保留 `delivery.probe_phase_report_sha256` 原始字节绑定。诚实边界：仍不能密码学证明探针确实执行过，真实执行/外部拒绝证据仍依赖容器外强制点日志与 Owner attestation（docs/18 §0/§2.3/§3.2）。回归：活体观测形状、缺 `proxy_env_present`、hostname/platform/python/resolver/proxy 不匹配、live proxy 非空、CLI 环境/ resolver 不匹配退出 64（11 项新增断言） | docs/18 §0/§1.3-10/§2.3/§3.2/§3.3/§3.4/§5.1/§5.2/§5.3；`probe_egress.py`（`PROBE_ENVIRONMENT_KEYS`、`observe_live_environment`、`validate_probe_phase_environment`、`precheck_probe_report`、`build_probe_phase_report`、`main`、`_self_test`） |
| F2 `whitelist.m1-isolated.json` E3 purpose 要求替换为实际 Mars resolver `127.0.0.53` 并重算摘要，但验证器要求 E3.host=`127.0.0.11`，照做 exit 64；docs/18 §5.3 需指向正确做法 | Major | 修正 E3 `purpose` 文案为与代码精确基线一致的说明：host `127.0.0.11` 由 `REQUIRED_ALLOWLIST_SPECS` 钉死，替换 resolver 须同步修改代码基线、`policy_digest`/配置 pin、脚本哈希并 Owner 重审，不能仅改配置文件；重算并更新 `policy_digest=sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871`、`config_sha256=453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d`；docs/18 §5.3 指向上述正确流程；回归：自测断言 E3 purpose 含 `REQUIRED_ALLOWLIST_SPECS` 且不含旧替换文案；临时配置 E3 host=`127.0.0.53` 并重算摘要/匹配 pin 仍 `CONFIG ERROR: allowlist['E3'].host must be '127.0.0.11' for required baseline` 退出 64 | docs/17 §16；docs/18 §2.1/§5.1/§5.2/§5.3；`whitelist.m1-isolated.json`；`probe_egress.py`（`_self_test`、`REQUIRED_ALLOWLIST_SPECS` 校验） |
| F3 docs/17 与 docs/18 仍写死远端提交短哈希/rev5 推送状态，连续三轮陈旧；本轮起不得写死具体远端 OID，省略或写动态获取方式 | Major | 删除 docs/17、docs/18 中写死的远端提交/推送状态等易变表述与历史短哈希；改为说明推送状态与远端引用动态查询：`git ls-remote origin refs/heads/c2j/m1-gates`、`gh pr view 20 --json headRefOid,state`；历史复核记录仅保留结论与链接；验证：对 docs/17、docs/18 正则检索陈旧 OID/推送状态措辞无匹配 | docs/17 头部/§11/§14/§15/§16；docs/18 头部/§5.2 |
| F4（20-r6 提出；rev 6 对账漏记，rev 7 文档补正）phase 报告 1 小时过期后阶段 2 只能退出 64，原方案未写明重跑成本与授权窗口约束 | Major | 仅文档补正（20-r7 M1）：`docs/18` §4.3 明确 `PROBE_PHASE_MAX_AGE_MS=3600000`（1 小时）评估窗口不可续期；若容器外采集强制点日志/attestation 等耗时越过 1 小时导致阶段 2 退出 64，不能仅重跑阶段 2 或复用旧 `probe_phase.json`，必须在 Owner 授权时间窗口内重新执行阶段 1 + 阶段 2（重新 probe、重新采集证据、重新 attest 与评估）；授权窗口不足时不得开测或继续，不能拆窗绕过。`docs/17` §0/§16、`docs/18` 头部与 PR 描述统一计为五项 F1–F5 | `docs/18` §4.3/§5.3；`docs/17` §0/§16；PR 描述；`probe_egress.py` 未改（`PROBE_PHASE_MAX_AGE_MS=3600000` 保持） |
| F5 `--self-test` 使用合成全绿对，补 docstring 明确不是真实性/真探针校验 | Minor | `_self_test` 增加 docstring，脚本头 Rev 6 条目与 CLI `--self-test` help 同步声明：使用合成 allow/deny 配对与合成证据，仅校验内部逻辑一致性/fail-closed，**不是真实性检查，也不证明真实网络探针运行或真实拒绝证据**；回归：自测断言 `_self_test.__doc__` 含 `synthetic all-green fixtures` 与 `NOT an authenticity check` | `probe_egress.py`（模块 docstring、`_self_test` docstring、argparse help、`_self_test` 断言）；docs/18 §0/§2.3/§3.4/§5.1/§5.2 |

**本机验证（非 Mars 实跑）**：

- `python3 -m py_compile experiments/m1/egress-whitelist/probe_egress.py` 通过（exit 0）；
- `--self-test` → `SELF-TEST checks=163 failures=0`（exit 0；无外部网络；包含 rev 6 F1/F2/F5 回归）；
- `--print-script-hash` → `sha256:65740899503693d5f78d7adba023a97c8b9724822271ebc6473696ef4000aae5`（脚本 5364 行）；
- `--print-digest` → `sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871`；`--validate-config` 带双 pin → `CONFIG VALID profile_id=opencode-v1-m1-isolated profile_version=1 policy_digest=sha256:02f190... config_sha256=453647...`（exit 0）；
- CLI 负例（临时目录，退出 64、无 traceback、不输出 PASS）：F1 伪造 `environment.hostname=forged-other-container` 且匹配证据哈希 → `REPORT ERROR: probe report environment.hostname does not match live evaluation environment` 与 `probe report environment.system_nameservers does not match live evaluation environment (report=['127.0.0.11'] live=['4.4.4.4', '8.8.8.8'])`；F2 E3 host=`127.0.0.53` 重算摘要/匹配 pin → `CONFIG ERROR: allowlist['E3'].host must be '127.0.0.11' for required baseline`；F3 `rg` 无陈旧 head/push 表述；F5 docstring/help 声明合成全绿对非真实性校验；
- rev 7 文档补正（20-r7 M1/M2/N1/N2）：仅改 `docs/17`、`docs/18` 与 PR 描述；`probe_egress.py`（`sha256:65740899503693d5f78d7adba023a97c8b9724822271ebc6473696ef4000aae5`，5364 行）与 `whitelist.m1-isolated.json`（`config_sha256=453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d`）未改，`--self-test` 保持 `checks=163 failures=0`；docs/18 §4.3 写明 1 小时过期须授权窗口内重跑 phase 1+phase 2，§3.4/§5.3 写明阶段 2 同容器或固定 `--hostname` 一次性容器并只读挂载容器外 `deny_evidence.json`/`deny_raw.log`，§2.3 表格空行已删；PR 描述 docs/17 行数按实际更新。
- 合并边界：PR#20 **保持 OPEN，不合并**；按 Owner 明确的新合并纪律，本轮修订提交至在途分支，先经独立对抗复审（与实施者不同 agent）再由 Owner 亲审批准后才允许合并。
