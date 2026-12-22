# EvoRemote M1 审批语义章（E6 夜间无人值守审批设计）

- 日期：2026-12-22
- 状态：**纯设计文档，供 Owner 审阅**；零产品代码改动，不实施任何审批逻辑。文中每条与既有设计不同的地方标注「新增」或「变更」并给出依据。
- 基线：`origin/main` `1eef50d`（含 docs/14 rev 3.2 `fb392f5`、docs/15 E2 Controller、docs/16 E3 Runner）。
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

**核心设计选择**（与 docs/14 §3 一致，仅补充可执行细节）：

- **默认不自动批准**。自动通过只来自 owner 显式确认、绑定迁移包策略摘要、并在 commit 事务内兑换为 attempt 绑定的 pre-commit grant；且只允许选择 provider 的 `allow_once` 选项（新增：不得自动选 `allow_always`）。
- **范围外 = 排队，不等于失败**，但排队必须发生在策略声明的允许范围内；策略未声明的工具类/路径/网络直接拒绝（fail-closed）。
- **权威裁决在 Controller**。Runner 不自行用本地缓存决定自动批准；每个工具权限请求先持久化到 Controller，由 Controller 原子检查当前 epoch/attempt/policy/grant，再返回裁决；Runner 执行前复核 current epoch/attempt/runtime state（对齐 #111 第 5b 步 TOCTOU 复核形态）。
- **过期/撤销/收紧对「下一次」请求与「迟到」作答生效**，不宣称能撤回已执行外部副作用（对齐 #111 与 docs/01 §7）。

---

## 1. 锚点现状与既有实现差距

| 层 | 既有实现（实读） | 与本文设计的关系 |
|---|---|---|
| 协议线类型 | `ApprovalRequest` / `ApprovalScope{tool_class, logical_path_prefix}` / `ApprovalOption{option_id, label}`（`crates/evoremote-protocol/src/lib.rs:376-400`；现有 option **无 provider kind 字段**）；`CreateApprovalBody` / `AnswerApprovalBody`（`src/e2.rs:239-258`） | 保留既有字段；「变更」`ApprovalOption` 增补 provider 原始 `kind`（字符串，不经 `deny_unknown_fields` 丢弃未知值；自动路径仅认精确 `allow_once`，其它值不作 allow 推断，见 §4.4/§5.2）；「新增」policy 摘要/版本与 grant 绑定；审批 DTO 仍不含秘密 |
| 包 `policy` 类目 | `PolicyCategory{authority, digest, policy_version, requested_host_invoke}`（`src/e2.rs:307-312`）；`validate_package` 校验 authority、`sha256` 格式与 `requested_host_invoke` 的 PR#10 注册表闸门（`crates/evoremote-controller/src/package.rs:317-333,415-440`）；`validate` 另校验 `policy_version` 与迁移事务相等（`execution.rs:2211-2228`） | **缺口**：当前 `digest` 只是格式校验，包内没有策略正文，无法在服务端重建权威策略。本文「新增」`approval_policy` 正文 + 规范编码摘要重算；只校验格式不足 |
| Controller 审批 | `create_approval` 仅接受当前 owner `RunnerPrincipal` 且迁移处于 `Committed`/`Resumed`；只创建 `pending` 记录并落事件/审计；重复 `approval_id` 返回冲突 `approval_exists`；`answer_approval` 校验 `already_answered` / `expired` / `stale_epoch` / `stale_attempt` / `stale_grant_version` / `unknown_option`，拒绝也落审计（`crates/evoremote-controller/src/execution.rs:3529-3720`） | 保留既有原因串、阶段前提与优先落审计；「新增」revoked、policy 摘要/版本不匹配、current authorization version 校验、自动裁决、持久队列与 grant 兑换；「变更」同内容重复 `approval_id` 幂等重放返回原记录、不同内容冲突拒绝（见 §4.4/§6） |
| Ready/commit 凭据 | `ReadyCredential` 绑定 `policy_version`（`src/e2.rs:84-98`），commit 先校验迁移阶段/幂等/Ready 凭据版本与绑定（`execution.rs:2638-2710,2844-2922`） | `ReadyCredential` 在 validate 时签发，仅「变更」增加 `policy_digest`（此时尚无 grant）；commit 记录与目标 attempt「变更」绑定 `grant_id/grant_version`（docs/02 §11.2 凭据绑定语义延伸，见 §4.3） |
| Runner 运行期 | `RuntimeState{Running,WaitingApproval,Blocked,Stopping,Stopped}` 与严格转换表（`crates/evoremote-runner/src/runtime.rs`）；`PermissionMode::{FailClosed,AutoApprove,Deny}` 仅本地模式，`AutoApprove` 当前选第一个带非空 `optionId` 的 allow kind（`allow_once` 或 `allow_always`），遇到未知 kind 即不选并拒绝（`toolhost.rs:731-807`） | `WaitingApproval` 仅作为运行期状态通路；「变更」AutoApprove 不得替身 pre-grant：自动选择须由 Controller 裁决且只能选 `allow_once`；未知 kind 不自动批准 |
| EvoBuddy #110/#111/#112 | #110：批准绑定 capabilities+execution+content_hash 指纹，fail-closed，版本重审，拒绝事件+持久兜底记录；#111：`ApprovalState{Approved,Pending,Revoked,Invalid,Unavailable}` 与 `RejectionReason{Disabled,Undeclared,NotApproved,Revoked,FingerprintChanged,IntegrityUnavailable}`，六步闸门与 TOCTOU 复核；#112：`mutation=true` 4 条仅保留未开放 | **仅复用形态与枚举命名**，不复用插件对象/存储（见 §7）。grant/审批 gate 的 state→reason 枚举与 #111 对齐（§5） |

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
| `policy ceiling` | 服务器侧组织/项目/任务策略上限；包内策略只能等于或收紧它，不能放宽（docs/02 §11.1） |

**不变量**（每条配 §8 可判定验收）：

1. **单一权威**：Controller 持久状态是审批/ grant 的唯一权威；Runner 不根据缓存或本地 `AutoApprove` 绕过 Controller 裁决。
2. **先持久化后生效**（persist-first）：grant 签发/兑换/撤销、审批创建/裁决都以候选状态克隆 + 原子提交落盘后才生效；持久化失败回滚内存且不产生副作用（AGENTS.md 第 9 条）。
3. **一切转换走显式状态表**：grant 与审批记录的状态转换集中定义、拒绝也落审计（AGENTS.md 第 10、13 条）。
4. **不自动批准默认策略外请求**；已批准不自动续用；策略收紧/撤销对下一次请求与迟到作答立即生效。
5. **多选项保真**：provider 的权限选项集合与 `option_id` 原样保存在审批记录中；不得把多选项压成单一 allow/deny；自动路径只映射到显式 `allow_once`。
6. **审批 DTO 不含秘密**：`description` 是脱敏的可读描述，不含命令参数中的 secret、环境变量值或文件内容；只允许引用非敏感标识。
7. **C 条件纪律**：核心工作整夜排队不构成「夜间无需人工交互」通过依据（docs/14 §0、§3 验收门）。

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
| `resources` | 仅用于绑定与展示/准入；审批语义不据此自动批准任何工具 |

### 3.2 规范编码与摘要

- 规范编码（「新增」可执行定义）：UTF-8 JSON、对象键按字节字典序排序、无多余空白、整数无前导零、禁止重复键、字符串不做隐式 Unicode 归一（保留原码点）；数组保持语义顺序（`tools` 在算摘要前按 `(tool_class, logical_path_prefix)` 规范排序后比较/编码，避免导出顺序造成伪差异）。
- `digest = "sha256:" + hex(SHA-256(canonical_json(approval_policy)))`。
- 摘要证明内容一致，不单独证明来源；来源由认证通道/上传会话与 manifest 绑定（docs/02 §11.2 既有语义）。`digest` 覆盖 `approval_policy` 正文；`authority`/`policy_version`/`requested_host_invoke` 由既有独立校验覆盖，不随该摘要变化。
- 摘要进入 Ready 凭据与 commit 凭据链（§4.3）：`ReadyCredential` 在 validate 阶段签发，增加 `policy_digest` 字段；grant 在 Ready 后签发并绑定同一摘要；commit 记录/目标 attempt 绑定 `grant_id/grant_version`。

### 3.3 validate 阶段校验顺序（确定性，失败即拒绝并审计）

1. 既有包级准入顺序不变：非 JSON/非对象根 → `malformed_package`；拒斥类目（如 `approval_responder`）或未知顶层键 → `rejected_category`（优先于缺失类目）；缺必需类目 → `missing_required_category`；嵌套未知字段/未知枚举等结构解析失败 → `malformed_package`（实读 `package.rs:151-296` 与 docs/15）。`approval_policy` 在既有 `policy` 类目解析后按以下顺序补充校验。
2. `authority/policy_version/digest` 基础校验（authority 精确匹配、digest 合法、`policy_version` 与迁移事务一致）——保持既有行为。
3. **重算摘要**：按 §3.2 计算 `approval_policy` 摘要并与 `digest` 比较，不一致 → `invalid_category_content`（category=`policy`），不签发 Ready 凭据。包总大小由现有 `MAX_PACKAGE_SIZE`（16 MiB）及上传分块上限约束（`execution.rs:48,1526-1538`）；反序列化深度沿用 serde_json 递归上限；「新增」规范化/摘要计算需设置显式最大深度与节点数上限，防止恶意嵌套在规范编码阶段放大资源消耗（AGENTS.md 第 15 条）。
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
- grant 过期时间由 owner 显式设定，必须有上限（建议不超过迁移事务/授权窗口；M1 取实验授权窗口内，具体数值 owner 审阅时确认）；`expires_at_unix_ms > issued_at_unix_ms`。

### 4.2 签发时机与权威性（「变更」：相对 docs/14 §3「发起时形成」的时机澄清）

docs/14 §3 写「用户在发起『夜间转移』时显式勾选……形成 pre-commit grant 对象」。UI 勾选仍在桌面发起「夜间转移」时收集，但**权威 grant 记录在 validate 通过、策略正文与摘要已校验且迁移进入 `Ready` 之后、`SourceReleased`/`commit` 之前**由 Controller 持久签发（这是对 docs/14 §3 字面「发起时形成」的变更，不改变「pre-commit」约束；当前 `validate` 在 `Exporting/Validating` 校验通过后进入 `Ready` 并签发 `ReadyCredential`，`execution.rs:2083-2344`，`ValidateBody` 为空且 `deny_unknown_fields`，故不向 validate 请求体塞入 grant 字段）：

1. 桌面 UI 在发起时收集 owner 勾选的范围与过期时间（本地意图数据），待 `validate` 返回 `Ready` 与 `policy_digest` 后再提交；意图不写为权威 grant。
2. Controller 在迁移处于 `Ready`（`ReadyCredential` 已签发）且尚未 `SourceReleased`/`Committed`/`Aborted` 时校验：`migration_id` 属于该租户；`ReadyCredential` 未过期且绑定当前迁移；`policy_version/policy_digest` 等于已校验包/有效策略；scope ⊆ `pre_grantable`；`expires_at_unix_ms` 有效；无其它非终态 grant。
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

### 4.4 运行期自动授权判定

Runner 收到 ACP `session/request_permission`（或等价工具权限请求）时：

1. 先将请求作为 `approval request` 提交 Controller 持久化（含 provider options 原样列表——每个选项携带 `option_id/label/kind`，脱敏描述、`expires_at`），**此时不执行任何副作用**；重复同一 `approval_id`/幂等键且内容相同返回原记录（不重复创建），同 key 不同内容冲突拒绝并审计。
2. Controller 按 §5 矩阵原子评估：对象是否在策略声明范围、是否命中当前 attempt 已兑换的 `issued→redeemed` grant（scope、policy digest、grant_version、epoch/attempt、过期/撤销）以及 provider options（必须有显式 `allow_once` 且无未知 kind）。
3. 命中且合法 → 持久化 `auto_approved` 决定、选中的 `option_id`、`grant_id`、命中 scope、审计/事件；返回 Runner。Runner 在应用前核对 current epoch/attempt/runtime state 仍匹配（TOCTOU 复核；不匹配则拒绝并审计），按 `waiting_approval` 状态转换表路径进入/退出（若已在 `WaitingApproval` 按表处理），然后才把选项回给 provider。
4. 未命中（无 grant、过期、撤销、范围外但策略声明允许、或 provider 无显式 `allow_once`/有未知 kind）→ 创建/保持 `pending` 审批记录，任务经转换表进入 `WaitingApproval`，Runner 停止派发新副作用但保持可恢复；不得失败退出，不得自动拒绝成失败（除策略 `denied`/`undeclared` 前置拒绝外）。
5. 自动批准只选择 `allow_once`；provider 只提供 `allow_always` 时不自动选，按排队处理（并审计 `auto_grant_no_allow_once`）。未知选项 kind 不按名称/子串猜测，按 §5 处理。

### 4.5 过期与撤销的生效点

- 未兑换 grant 过期：兑换拒绝 `grant_expired`，记录 `issued→expired` 审计；不得晚到复用。
- 已兑换 grant 过期/撤销：在下一次自动授权评估时发现并转换 `redeemed→expired/revoked`（落审计），本次请求不走自动路径，转入排队（过期）或以 `revoked` 拒绝（显式撤销，见 §5 决策表）。
- 对已产生的 pending 审批：若 grant 被撤销，pending 记录本身不自动批准；作答校验继续按审批/grant 状态裁决（若审批/grant 已撤销 → `revoked` 拒绝迟到作答并关闭记录）。人工作答若在 policy 仍允许范围内且审批未被撤销，仍可由 owner 显式作答；但这不来自 pre-grant 自动授权。
- 撤销/过期不追溯撤销已执行的工具副作用；待核查的外部效果沿用 docs/01 §7 未知效果语义。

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

### 5.2 工具请求授权判定矩阵（固定优先级，命中即停）

本表用于 Controller 对 Runner 送达的 `approval request` 做**自动授权裁决**；次日人工作答走 §5.3，不由本表自动批准。

| 顺序 | 条件（同时成立取序号小者） | ApprovalState | 拒因 / 结果 |
|---|---|---|---|
| 1 | 任务/attempt 处于禁用、冻结、`Stopping/Stopped`，或请求 epoch/attempt 不是当前 owner | 前置（#111 第 1 步语义） | `disabled`，拒绝并审计（不排队） |
| 2 | 请求 scope 不在策略声明集合内（未声明工具类/路径越界） | 前置（#111 第 4 步语义） | `undeclared`，拒绝并审计（不排队） |
| 2a | 请求 scope 命中策略显式 `denied` 项 | 前置 | `disabled`，拒绝并审计（不排队） |
| 3 | Controller 权威存储/策略记录/approval 或 grant 记录不可读、损坏，或时钟/授权代际不可判定 | `unavailable` | `integrity_unavailable`，fail-closed 保持阻塞/待核查；不自动批准、不假装成功 |
| 4 | approval 记录或 grant 被**显式撤销**（含 `policy_superseded` / `migration_aborted` / 权限撤权） | `revoked` | `revoked`，拒绝并审计；不自动批准、不降级为排队 |
| 5 | 记录绑定与当前状态不一致：policy_version/policy_digest/scope/attempt/epoch/grant_version 失配，或请求绑定后 provider options 指纹变化 | `invalid` | `fingerprint_changed`，拒绝旧授权并审计；按当前有效策略将本请求重新受理（如仍在声明范围则作为新记录排队） |
| 6 | 无 approval 记录 / 审批仍待决 / 无已兑换 grant / grant 尚未兑换或已过期（自动路径无有效授权）/ 在策略声明内但不在当前 grant scope 内 | `pending` | `not_approved`：持久化 pending 审批记录，Runner 经转换表进入 `WaitingApproval` 排队（不是任务失败） |
| 7 | 命中有效已兑换 grant，G1–G6 全部 match（本表 1–6 均不命中，且未过期/未撤销），provider options 含显式 `allow_once` 且无未知 kind | `approved` | 不拒绝；自动选择 `allow_once`（仅 `allow_once`）并落 `auto_approved` + 审计 |
| 7a | 条件 7 的 grant/binding 全匹配，但 provider 仅有 `allow_always` 或含未知 kind | `pending`（不自动通过） | `not_approved` + 审计 `auto_grant_no_allow_once` / `unknown_permission_kind`；进入排队等待人工处理（未知 kind 不应答 allow） |

说明：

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
| 10 | 全部通过 | 接受；仅当 Runner 当前仍为 `WaitingApproval` 且 epoch/attempt 匹配时 Runner 应用，否则 Runner 拒绝并落审计 |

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

- **持久记录**：每个权限请求在 Controller 权威状态落一条 `ApprovalRecord`（`approval_id` 为稳定幂等键，绑定 tenant/task/attempt/epoch/grant_version/policy_version+digest/scope/description/options/expires_at/created_at/status）。记录落盘成功后才通知 Runner 进入等待；落盘失败不进入 `WaitingApproval`、不执行工具、返回显式失败并审计（persist-first）。
- **运行期转换**：Runner 通过 `transition_attempt` 执行 `Running → WaitingApproval`，落 applied 审计与 `approval_waiting` 事件；期间停止派发新副作用、保持心跳与控制通道可恢复、不退出、不释放执行权、不新建 writer。作答/过期/拒绝后经转换表 `WaitingApproval → Running`（或 `Blocked`/`Stopping`），非法转换拒绝并审计。
- **离线语义**（docs/02 §7）：笔记本离线时审批保持 `pending` 直到 `expires_at`；默认不自动批准，也不静默自动拒绝。到期由 Controller 原子置过期、发 `cancelled/deny` 裁决给 Runner（不得执行工具）；Runner 记 `approval_expired`、转回 `Running` 并把拒绝结果交给 Agent（Agent 可继续其它不越权工作或进入 Blocked）；审计留痕。
- **次日批量作答**：桌面重新上线后按 task/attempt 列出 pending 队列，逐条提交 `option_id`；校验按 §5.3；作答持久化后事件 `approval_answered`，Runner 下次拉取/通知时校验后应用；旧 epoch/attempt、过期、撤销后的作答一律拒绝并审计。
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
| B1 | grant 签发子集 | scope 含 `requires_approval`/`denied`/未声明项 → 签发拒绝 `undeclared`/`disabled`，留审计 |
| B2 | commit 兑换原子性 | 正常 commit 后 grant=`redeemed` 且绑定新 `attempt_id`/epoch；commit 持久化失败回滚：grant 仍 `issued`、迁移不前移、无部分生效 |
| B3 | 过期/撤销兑换 | `issued→expired` 后 commit → `grant_expired` 拒绝 + 审计；`issued→revoked` → `grant_revoked`；重复 commit 幂等重放不二次兑换 |
| B4 | 凭据绑定 | Ready/commit 凭据绑定 `policy_version + policy_digest + grant_id/grant_version`；跨迁移/跨 epoch 复用 grant 或交付旧 digest 被拒并审计 |
| C1 | 范围内自动通过 | 有效 grant 覆盖的 `fs_write`/terminal 请求 0 人工自动通过，只选 `allow_once`，事件/审计链（`approval_requested`/`auto_approved`/`grant_redeemed`）完整，副作用落地 |
| C2 | 仅 `allow_always`/未知 kind | 不自动批准（`auto_grant_no_allow_once`/`unknown_permission_kind`），进入 `WaitingApproval` 排队，不产生副作用 |
| D1 | 范围外排队 | 策略声明为 `requires_approval` 的请求 → `WaitingApproval`（运行期状态，不是迁移 phase、不是失败）；无副作用派发；重启 Controller/Runner 后队列仍在 |
| D2 | 离线/过期 | 客户端离线期间保持 pending；到达 `expires_at` 自动关单、不自动批准、不执行工具、落审计 |
| E1 | 迟到作答 | 过期后作答 `expired`；撤销后作答 `revoked`；旧 epoch `stale_epoch`；旧 attempt `stale_attempt`；旧 grant_version `stale_grant_version`；策略变更 `fingerprint_changed`；跨租户不可见 |
| E2 | 多选项保真 | 多选项 provider 选项集合原样保存；作答按 `option_id` 映射；不得压缩为单一 allow/deny |
| E3 | 策略收紧运行期裁决 | 收紧后未兑换 grant 自动 `revoked`，已兑换 grant 下次自动请求按矩阵拒绝/排队；旧版本待决作答被拒；拒绝全落审计 |
| F1 | 秘密与边界 | 审批 DTO/事件/审计不含秘密值；`requested_host_invoke` 申请 4 条 `mutation=true` 任一 → 422 `host_invoke_gated`；读路径仍可用 |
| F2 | C 条件纪律 | 预授予范围内审批 0 人工通过并有审计链；整夜仅排队不被记录为 C 条件通过 |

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
| #111 闸门 state 枚举与拒因 | 复用 5 态 + 6 拒因命名/语义；前置条件 disabled/undeclared 顺序一致；过期归类 pending/not_approved，作答/兑换保留具体 reason | §5.1–§5.4 |
| #111 兜底记录/拒因审计/TOCTOU 复核形态 | 采用：拒绝全落审计 + Runner 应用前复核 | §4.4、§5.2 |
| #110 指纹+fail-closed+版本重审形态 | 采用为 policy digest + 版本单调 + fail-closed；不复用插件对象 | §3、§7.2 |
| EvoPlugin-Spec PR#9 §6.7 / PR#10 授权面边界 | 明确分离；`mutation=true` 4 条未开放不阻塞 M1，且不被打开发；validate 拒绝 `host_invoke_gated` | §7 |
| 既有实现差距如实标注 | 已列：policy 正文缺失、digest 未重算、无 grant、answer 缺 revoked/current grant 校验、Runner AutoApprove 本地模式待替换 | §1、§5、§9 |
| 零产品代码改动 | 满足（仅新增文档，脚本另见 docs/18） | git diff 核对 |
