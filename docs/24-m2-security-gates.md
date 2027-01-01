# EvoRemote M2 前四道安全 Gate 定稿 + 供应链/出口门禁脚本与清单

- 日期：2026-12-31
- 基线：`origin/main` `cd6a571`（PR#24 M2 无人值守硬化差距审计），分支 `c2j/m2-security-gates`。
- 范围：**仅新增** `docs/24-m2-security-gates.md`（本文件）与 `deploy/` 下新增文件（`supply-chain-gate.py`、`mars-egress-probe.py`、`m2-gates-checklist.json`、两个 supply-chain gate 示例配置、`tests/` 离线自测夹具与结果）。**未改** `crates/`、`docs/21*`、其它既有 docs、`deploy/production-checklist.json`（既有 schema 未动）与 EvoBuddy 仓。
- 定位：把 docs/14 §4 与 docs/21 §1.4 所列「M2 前 gate 四项」**定稿为可执行规范 + 交割脚本**，同时**诚实标注哪些仍待 Mars 真机/生产强制点/镜像仓库复验**。不把「文档定稿」写成「已验证」，不把「digest 固定先例」写成「签名/SBOM/漏洞门已闭合」。

**一句话结论**：四道 gate 的**规范与门禁脚本已定稿交付**；其中 ① 威胁模型与 ② 秘密注入范围是**纸面定稿**（对应生产强制/接线仍缺失），③ 出口策略**仅有隔离容器实测证据**（Mars 真机复验待做），④ 供应链**仅有 digest 固定先例 + 离线门禁脚本**（真实镜像签名/SBOM/漏洞扫描均未产出）。四者均**未达可宣称「M2 gate 通过」的状态**，交付物是把「如何判通过、如何留证、如何降级」事先固定下来，避免后续以未注明的例外绕过。

---

## 0. 四道 gate 判定结论摘要

| Gate | 文档章节 | 定稿产物 | 状态 | 未闭合/待复验 |
|---|---|---|---|---|
| ① 威胁模型定稿 | §1 | 信任等级表 + 威胁面逐项 + 残余风险/缓解清单（doc 层） | 纸面定稿；隔离技术未实测 | gVisor/Kata/UVM 隔离未评估实测；Runner toolhost 审批/租约未接线（见 docs/21 §1） |
| ② 秘密注入范围核定 | §2 | 可注入 ref 类型表 + 授权/生命周期/吊销/审计边界 + 禁止项（doc 层，对齐 docs/12） | 纸面定稿；接线未实现 | 服务器侧 secret-ref 解析注入代码未实现（docs/21 §1.4 gate ②） |
| ③ 网络出口策略边界 + Mars 实测规程 | §3 | 强制/非强制边界表 + Mars 复验规程 + `deploy/mars-egress-probe.py` | 隔离容器已实测；Mars 待复验 | Mars 真机/生产强制点、透明代理、ICMPv6/其它 ICMP、DNS 隧道等见 §3.4 |
| ④ 镜像供应链门禁 | §4 | 准入规则 + 拒绝矩阵 + `deploy/supply-chain-gate.py` + 离线 fixture | 脚本离线可用；真实镜像未签名/未扫 | 无真实镜像签名、无 SBOM 生成/归档、无漏洞扫描证据（digest 先例仅内容寻址） |

---

## 1. Gate ① 威胁模型定稿（docs/01 §10.2）

### 1.1 门位与范围

docs/01 §10.2 要求「生产启用前定义威胁模型：用户代码、Agent、插件、MCP、镜像构建者、Runner 和控制面各自的信任等级；容器逃逸、跨租户访问、包污染、网络出口、供应链和秘密泄漏均须覆盖。按信任等级决定普通容器是否足够；隔离方案须实测而非只记录配置」。docs/14 §4 把此项列为 M2 前 gate（R11 对应的「威胁模型定稿」），docs/21 §1.4 gate ① 判定为「未闭合：仓库无定稿文档、容器隔离未评估实测」。本节给出定稿。

### 1.2 信任等级表

| 实体 | 信任等级 | 依据/边界 |
|---|---|---|
| 控制面 Controller | **受信**（权威执行权/策略/grant/审批/审计唯一来源） | docs/01 §3.2、§10.1；不暴露给任务容器；其网络出口与任务容器隔离（docs/18 §1.2） |
| Runner 进程 | **受信**（受控执行者，loopback 控制通道） | docs/16 §3.7；Runner 控制面与任务容器出口隔离；其凭据任务级/短期/可撤销（docs/02 §9） |
| 镜像构建者（image builder） | 受信但**需签名+SBOM+漏洞门兜底** | 镜像内容运行期不变，偏差触发降级；digest 固定是必要非充分条件（§4） |
| 插件（plugin）/扩展加载器 | **半受信** | EvoBuddy PR#110/#111/#112 已有宿主侧批准强制（指纹+fail-closed+TOCTOU），但那是 EvoBuddy 宿主侧资产，非 EvoRemote 容器内运行时强制；映射到容器内等效强制待接线 |
| MCP 连接/外部服务 | **半受信** | 只传配置引用或已审计结构化描述，远端重建连接，不迁原连接/管道/未决请求（docs/01 §3.3）；MCP 外部端点的出口受 §3 白名单管辖 |
| Agent | **不可信** | 可能主动/被诱导访问任意域名/端口/协议、读写任意路径；其输出/自报不作证据（docs/18 §1.2） |
| 任务容器内用户代码 | **不可信** | 容器非完备安全边界；可借此仅强制其网络出口与文件可写范围，不把容器描述为完整沙箱（docs/01 §10.2） |

### 1.3 威胁面逐项覆盖

| 威胁 | 威胁模型结论 | 强制/缓解现状 | 状态 |
|---|---|---|---|
| 容器逃逸 / 宿主提权 | 普通容器不等于安全边界；面向不可信代码/多租户应评估 gVisor/Kata 等；容器策略建议非 root、只读根、去 capability、no-new-privileges、不挂 Docker socket/宿主 HOME/宿主 PID ns（docs/01 §4） | 配置层建议（docs/01 §4）已写；**gVisor/Kata/UVM 等实测缺失**，无可引用的逃逸面测试证据 | 残余风险，**未验收** |
| 跨租户访问 | `tenant_id`/项目/工作区/用户/设备/服务主体逐级归属；存在性探测不得向跨租户调用者泄露（AGENTS.md 第 14 条；docs/02 §11.4 跨租户拒绝） | Controller 审批路径已有跨租户 404 无 oracle 回归（docs/19 §3.2）；镜像/SBOM/漏洞等供应链物料的跨租户隔离不在本轮范围 | 部分覆盖（Controller 侧） |
| 包污染（依赖注入/镜像投毒） | 镜像按 digest 固定 + 签名 + SBOM + 漏洞门（§4）；项目依赖预置，不自动安装（docs/14 缺口 5） | digest 先例存在（docs/09）；签名/SBOM/漏洞门**未落地**（§4） | 未闭合 |
| 网络出口 | 默认拒绝 + 白名单（provider + git 测试远端 + 内部 resolver），域名/端口/协议维度强制，容器外强制点（docs/18） | 隔离容器已实测（28 用例）；Mars 真机/生产强制点待复验（§3） | 部分闭合 |
| 供应链 | 镜像签名/验签、SBOM 生成/归档、漏洞扫描阈值 fail-closed（§4） | `deploy/supply-chain-gate.py` 离线门禁已交付；真实镜像未签名/未扫 | 未闭合 |
| 秘密泄漏 | 值不打包、不进 manifest/日志/命令行/审批 DTO/提交记录；走服务器侧 Secret 引用解析注入（§2；docs/02 §7/§9） | docs/12 平台语义 + M1 审批 DTO 不含秘密已回归；服务器注入代码未实现 | 部分闭合（语义层） |

### 1.4 残余风险与缓解（显式列出，未实测＝未验收）

1. **强隔离（gVisor/Kata/UVM 类）未评估实测**：当前无任何真实运行数据支撑「普通容器 or 强隔离」的选型结论；在取得实测前，生产多租户/不可信负载**必须**按 docs/14 §4 选项 b 隔离实验边界运行，且不能宣称容器逃逸已缓解。**状态：未验收，待 Mars 专项**。
2. **插件/MCP 在容器内的运行时强制**：EvoBuddy 宿主侧资产（PR#110/#111/#112）不等同于 EvoRemote 容器内强制；容器内 Agent 能否绕开工具网关、访问网络/凭据须逐 profile 声明，不能强制时拒绝执行（docs/01 §10.2）。**状态：待接线，未验收**。
3. **允许通道（provider/git）内容外送/DLP**：不做内容审查，属业务固有通道，M2 前不闭（docs/18 §2.3）。
4. **共享 CDN/IP、DNS 重绑定、透明代理、ICMPv6、DNS 隧道**：见 §3.4 残余风险表，均为部署审查项或待探针覆盖项。
5. **镜像签名/SBOM/漏洞扫描**：见 §4，全部待真实镜像产出。

**随之而来的硬性纪律**：本节任何「受信/半受信」结论都不得被引用为「已验证」；隔离与签名的每一层，凡未取得实测证据的，在部署清单与 gate 结论中一律标注为「未验收/待复验」。

---

## 2. Gate ② 秘密注入范围核定表（docs/12 语义对齐）

### 2.1 可注入 ref 类型（M1/M2 范围）

权威拆分（docs/14 §2 缺口 4）：**打包权威在源端**（源端打包器生成**引用条目**，非值）；**解析权威在服务器**（服务器侧按任务授权由 Secret Service 解析注入）。

| ref 类型 | 用途 | 注入点 | 生命周期 | M1 实测 |
|---|---|---|---|---|
| `provider_api_key` | provider API 鉴权（zai-coding / glm） | 任务容器内 Runner 进程环境（Secret Service 解析） | 实验专用/低权限/可随时吊销；任务结束清空 | 服务端注入语义经 docs/12 A 线 Secret Service 实机对照；**注入代码未实现** |
| `git_test_token` | 专用测试 git 远端（HTTPS） | 同上 | 同上；仅 HTTPS，禁 SSH/git://（docs/18 §2.1 E2） | 同上 |

范围外（不注入、不打值、不迁移）：provider 会话各项隐形 HOME/数据库/账户状态、任意进程/服务凭据、SSH 私钥、云凭据、桌面 keyring 全量——一律拒绝或按任务显式授权后在服务器重建（docs/01 §5.2「秘密引用，不是秘密值」）。

### 2.2 任务级授权 / 生命周期 / 吊销 / 审计边界

| 维度 | 规范（对齐 docs/12 / docs/02） |
|---|---|
| 授权 | 按任务最小权限；命名空间由宿主从受信任来源推导（registry plugin id → `canonical_namespace`），**请求自报 namespace 即拒**（无自断言） |
| 生命周期 | 注入仅覆盖任务 attempt 存续期；短期、可撤销；凭据限定用途/对象/生命周期/接收方（docs/02 §11.1） |
| 吊销 | `secrets.delete`/`secrets.clear` 删除即撤销；撤销后旧授权不可续用；审计 `result=…` 记录 |
| 审计 | metadata-only JSONL、`0600`、`format_version`、序列号跨重开恢复、审计失败＝操作失败（fail-closed）；**不记值** |
| 错误语义 | keyring 不可用→`Unavailable`（无明文回退）；缺条目→`NotFound`；锁定→`Locked`；RPC 跨 ns 读→`NotFound`/`Denied`（无存在性 oracle） |

### 2.3 禁止项

1. 秘密**值**不得写入 manifest、日志、命令行、提交记录、审批 DTO（docs/02 §7/§9；docs/17 F1 已回归）。
2. 不整体复制本机配置目录 / 整个 HOME（docs/01 §4）。
3. 不迁移物理凭据/打开 socket/PID/进程句柄/审批 responder（docs/01 §5.2 不纳入清单）。
4. 不允许跨命名空间访问（物理键 `{ns}:{name}` 为隔离基底，RPC 层为强制边界）。
5. 不允许自报 namespace、不允许公共可写审计、不允许明文回退。

### 2.4 与 docs/12 语义对齐声明

上表逐条对应 docs/12「Mars 主线验证 A 线」已实跑语义：`unavailable_and_not_found_are_distinct`、`locked_backend_maps_no_storage_access_end_to_end`、`audit_log_has_0600_permissions`、`rpc_cross_namespace_isolation` 等。**边界**：docs/12 是 EvoBuddy `eb-api/secrets.rs` 的平台语义（RPC 层 + 物理层基底），EvoRemote 服务器侧「按任务授权解析注入到 Runner」的产品代码尚未实现——本 gate 只核定范围与语义，不宣称注入链路已交付（docs/21 §1.4 gate ② 判定一致）。

---

## 3. Gate ③ 网络出口策略边界 + Mars 实测规程（docs/18 复用）

### 3.1 已强制 vs 未强制（显式边界）

| 类型 | 内容 | 状态 |
|---|---|---|
| **已强制（隔离环境实测）** | 隔离任务容器 + 容器外强制点（iptables/ip6tables 默认 DROP + SNI 感知 TLS 透传代理），域名/端口/协议三维白名单；28 用例（4 allow/DNS + 24 deny）阶段 2 `overall=pass`（证据 `experiments/m1/results/egress/container/`） | 仅隔离 profile / 仅该次运行事实 |
| **未强制 / 待复验** | Mars 真机/生产出口强制点；透明代理检测；ICMPv6 与其它 ICMP 类型；IPv6 分片/扩展头；DNS 查询名隧道；共享 CDN/IP 的持续观测 | 见 §3.4 |

区分口径（诚实）：`experiments/m1` 的证据证明的是**隔离容器 + 隔离外部强制点**下白名单生效，**不等于** Mars 不受限网络或生产网络强制点已生效（docs/19 §2 已声明）。

### 3.2 判定标准（沿用 docs/18，不改写）

- **PASS** 仅当：阶段 1 `--probe-only` 保存 probe 窗口且 `overall=pending_evidence`；阶段 2 `--evaluate-report` 对同一任务容器（或复用固定 `--hostname` 的一次性容器）评估 `overall=pass`，且证据满足 schema v3（`policy_digest`/`config_sha256`/`summary_denied_count_delta` 全量必需、原始摘录/原始证据文件 SHA-256、探针脚本 SHA-256 入报告、证据窗口绑定真实 probe 时钟、阶段 2 活体环境重观测一致）。
- **FAIL**：任一 deny 用例仅有探针侧无响应而无容器外强制点拒绝证据；DNS 解析失败/无路由/连接前超时/通用 connect error 判 `inconclusive`→FAIL；deny 用例出现任何连通/握手/响应；pin 失配或格式错误（exit 64）。
- **PENDING**：探针通过但部署缺 Mars 真机证明（见 §3.3 归一化）。

### 3.3 可执行规程（Mars 真机复验）与证据留存

完整步骤由 `deploy/mars-egress-probe.py --plan --config deploy/mars-egress-config.json` 输出，要点：

**前置（不满足不得开测）**：Owner 授权窗口；Mars 可达；真实生产强制点（宿主 nftables/iptables/网络策略）位于**任务容器之外**并默认拒绝；容器内 resolver 与白名单 E3（`127.0.0.11`）**精确相等**，否则须改探针代码基线 `REQUIRED_ALLOWLIST_SPECS` + 重算 `policy_digest`/`config_sha256` + 重算脚本哈希 + Owner 重审（docs/18 rev 7 硬规则）；探针在**任务容器网络命名空间**执行。

**阶段 1 / 阶段 2**（钉死 pin，命令见 `--plan` 输出的 Phase 1 / Phase 2，等价于 docs/18 两阶段）：

```bash
python3 experiments/m1/egress-whitelist/probe_egress.py --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json \
  --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 \
  --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d \
  --probe-only --json-out probe_phase.json

# 容器外采集拒绝证据 -> deny_evidence.json + deny_raw.log，Owner attest 后：
python3 experiments/m1/egress-whitelist/probe_egress.py --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json \
  --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 \
  --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d \
  --evaluate-report probe_phase.json --evidence-file deny_evidence.json --raw-evidence-file deny_raw.log --json-out probe_report.json
```

**归一化**（deploy 门禁脚本）：

```bash
python3 deploy/mars-egress-probe.py --normalize <results-dir> \
  --config deploy/mars-egress-config.json --json-out mars-egress-verdict.json
```

归一化判定：`--normalize` 入口先执行与 `--validate-config` 等价的仓库 pin 校验（`probe_script_ref`/`whitelist_ref` 可解析且 `probe_script_sha256`/`expect_config_sha256`/`expect_policy_digest` 与仓库文件一致，失配或伪造配置返回 exit 64），再校验 `probe_report.json` 及 4 个伴随证据文件均在结果目录内（`resolve().is_relative_to(rdir.resolve())` 拒绝对外 symlink）且为常规文件：
- `probe_report.json`：`schema_version==1`、`phase=="evaluation"`、`errors==[]`、`cases` 非空且每项为含 `id`/`kind`/`inconclusive`/`probe_rejected`/`passed` 的对象（`overall=="pass"` 时不允许 `inconclusive==true`，deny 用例须 `probe_rejected==true && passed==false`，allow 用例须 `passed==true && probe_rejected==false`）、`environment` 非空对象、`probe_window_start_unix_ms`/`probe_window_end_unix_ms` 合法、顶层 `probe_phase_report_sha256` 与 `evidence_summary.delivery` 完整字段及 3 项 pin 一致；
- `deny_raw.log` 非空且 SHA-256 匹配 `delivery.raw_evidence_sha256`；
- `probe_phase.json` SHA-256 同时匹配顶层与 `delivery.probe_phase_report_sha256`，且为合法 JSON（`schema_version==1`、`phase=="probe"`、`overall=="pending_evidence"`、pin 与 cfg 一致）；
- `deny_evidence.json` 为合法 JSON（`schema_version==3`、pin 与 cfg 一致、`delivery.collected_outside_container==true` 且 hash 匹配、`summary_denied_count_delta` 为非负整数且 `>=` 需外部证据的 deny 用例数、`deny_events` 为**非空**对象数组，每项含非空字符串 `case_id`（不得重复）、`denied==true`、合法 `raw_excerpt_sha256` digest；且与 `probe_report.json` 中所有 `kind.startswith("deny")` 且非 `deny_proxy_env`（`EVIDENCE_EXEMPT_KINDS`）的用例逐一交叉核对，缺失或未知 `case_id` 均判 FAIL）；
- `phase2.exitcode.txt == "0"`。

通过上述校验且完成 Mars 真机证明（`deployment.real_host==true`、`attestation.status==mars_real_machine`、`attestation.attested_by` 与 `deployment.enforcement_point`/`resolver_host` 均非空且不含 `TODO`/`TBD`）→ **PASS**；探针 `fail`、报告/伴随证据损坏/重复键/非对象/symlink 越界、或任何 pin/证据失配 → **FAIL**（1）；配置 pin 不符或坏输入（含类型混淆/NUL 字节/不可读配置）→ **USAGE**（64，无 traceback）；探针与证据合法但缺完整 Mars 证明（容器替代或占位未填）→ **PENDING**（2，绝不当 PASS）。证据留存路径：`probe_phase.json`、`probe_report.json`、`deny_evidence.json`、`deny_raw.log`、`phase*/exitcode.txt`，归档至 `experiments/m1/results/egress/mars/`。

### 3.4 残余风险与待 Mars 复验项（docs/18 §2.3 原文，不重写为已覆盖）

- 透明代理（TPROXY/网关劫持）无探针覆盖 → 强制点部署确认，存在则白名单结论失效。
- ICMPv6/其它 ICMP 类型/IPv6 分片/扩展头 → 强制点须默认拒绝并做部署审查。
- DNS 查询名隧道 → resolver 侧过滤/日志为部署项。
- 共享 CDN/IP、唯一按 SNI/IP 粗放规则 → 由 `D11`/`D13` 检出；持续观测为时点验证。
- 允许通道内容外送/DLP → M2 前不闭。
- 探针是「策略有效性验证」非「永久证明」；容器重建/profile/白名单/镜像/DNS/脚本变更后必须重跑。

---

## 4. Gate ④ 镜像供应链门禁规范

### 4.1 digest pin 先例与不足

先例（docs/09 §1）：`evoremote-rust:bookworm` 按 digest 固定（例 `sha256:caace265…` round5、`f5285dfb…` r2 重构建；docs/12 容器镜像 `ebce98b2…`）。**不足**：digest 是**内容寻址**，只证明「内容与某哈希一致」，**不证明内容可信或没错**（docs/02 §11.2「摘要只证明内容一致，不证明来源」）。故 digest 固定仅是门禁的**一个分量**，签名/SBOM/漏洞门为独立强制项（docs/21 §1.4 gate ④ 判定与此一致）。

### 4.2 准入规则（fail-closed）

| # | 检查 | 通过条件 | 缺/坏时 |
|---|---|---|---|
| 1 | digest | `require.digest` 为真时，`image_digest` 形如 `sha256:<64hex>` 且**必须**提供 `digest_evidence` 对象（`attestation` 的 `image_digest` 匹配，或 `manifest_json` 字节 SHA-256 == `image_digest` 且与可选 `declared_sha256` 一致） | 缺失/`null`/畸形/缺失引用/SHA-256 不符 → FAIL；类型非对象 → USAGE(64) |
| 2 | 签名 | 遍历并聚合**全部**签名条目（不短路，任一条 FAIL 则整体 FAIL）；`ref`/`key_ref`/`blob_ref` 须为 `base_dir` 内非空常规文件（拒绝对路径与 `..` 越界）；有公钥与 `cosign` 时对内容 SHA-256 绑定 `image_digest` 的 `blob_ref` 执行离线 `cosign verify-blob --offline --insecure-ignore-tlog`（含超时限制；离线模式跳过透明日志 tlog，生产联网验签须另外启用 tlog） | 必签而缺失/空文件/目录/越界/`key_ref` 或 `blob_ref` 字段存在但空或非字符串/blob 未绑定/验签失败 → FAIL；`key_ref`/`blob_ref` 缺失（或 `null`）或 `cosign` 未装 → PENDING（**绝不 PASS**） |
| 3 | SBOM | 存在且解析为 SPDX 2.x（`spdxVersion` 匹配 `SPDX-2.*`、`SPDXID`/`name` 非空）或 CycloneDX 1.x（`bomFormat=="CycloneDX"`、`specVersion` 匹配 `1.*`、`components` 为列表）；`artifact_ref` 必须为非空字符串且等于 `image_digest` | 缺/格式错/`artifact_ref` 缺失/null/不符 → FAIL |
| 4 | 漏洞报告 | 已知 scanner schema（grype `matches[]` / trivy `Results[]`）；`config.vulnerability.scanners` 须为非空白名单列表（`grype`/`trivy`）；仅接受 `negligible`/`low`/`medium`/`high`/`critical` 严重级，`unknown`/缺失/非字符串/未识别严重级一律 fail-closed；阈值拒绝布尔值/负数/非整数与未知键 | 未知 scanner / 未知或缺失严重级 / 超阈值 → FAIL |

### 4.3 拒绝矩阵汇总（供应链门禁口径）

| 情形 | 判定 | 退出码 |
|---|---|---|
| 无 digest / 畸形 digest | FAIL | 1 |
| `require.signature` 且无签名条目 | FAIL | 1 |
| 签名条目缺失 `key_ref`/`blob_ref`（或 `null`）/ cosign 未装（离线，且路径与 blob 绑定合规） | PENDING（非通过） | 2 |
| 签名空路径 / `key_ref` 或 `blob_ref` 存在但空或非字符串 / 目录 / 0 字节 / 越界 / blob 未绑定 `image_digest` / 验签失败 | FAIL | 1 |
| 无 SBOM / SBOM 格式错 / `artifact_ref` 缺失或与 digest 不符 | FAIL | 1 |
| 无漏洞报告 / 未知 scanner / 未知或缺失严重级 | FAIL | 1 |
| 漏洞计数超阈值（省略 `critical`/`high` 键时默认 0；仅显式 `null` 表示禁用该项阈值） | FAIL | 1 |
| 输入 JSON 未知键/重复键/超限（流式 4 MiB 上限）/坏 schema（含 `scanners` 非法、`thresholds` 含 bool/负数/未知键、`digest_evidence` 非对象） | USAGE | 64 |

退出码约定（两个 deploy gate 脚本统一）：`0=PASS`、`1=FAIL`、`2=PENDING`、`64=USAGE/坏输入`。**任何非 0 都不得当作通过**（fail-closed）。

### 4.4 脚本与离线 fixture

- `deploy/supply-chain-gate.py`：`--record <image record>` + `--config <gate config>` → 人类可读报告 + `--json-out` 机器报告；`--self-test` 离线回归。不做发布/签名/下载（无网络强依赖）。
- 示例配置：`supply-chain-gate-config.example.json`（全强制）、`supply-chain-gate-config.sig-optional.example.json`（签名可选，供离线冒烟）。
- 离线 fixture：`deploy/tests/fixtures/supply-chain/`（含 record、digest attestation、SPDX SBOM、grype 好/坏漏洞报告、签名占位）。

### 4.5 待复验（诚实披露）

**无真实生产镜像已签名 / 已生成 SBOM / 已跑漏洞扫描**。本 gate 交付的是「判定器 + 准入规则」，真实签名需镜像仓库/CI 引入 cosign（或等价）、SBOM 需 syft 类工具生成并归档、漏洞扫描需 grype/trivy 对生产镜像出报告——均属后续梯队/Mars 复验项，不宣称已闭合。另外，离线验签使用 `--insecure-ignore-tlog` 跳过透明日志，真实 `cosign` 二进制尚未在本机实测。

### 4.6 已知边界：SBOM 内容级 digest 绑定尚未实现

`deploy/supply-chain-gate.py` 当前**严格强制** `record.sbom.artifact_ref` 为非空字符串且等于 `record.image_digest`（缺失/`null`/不符一律 `FAIL`），但**尚未校验** SBOM 文档内容本身的 digest 绑定（如 SPDX `packages[].checksums`/`externalRefs` 或 CycloneDX `metadata.component.hashes`），因为既有离线夹具与真实生产 SBOM 尚未产出这些字段。待真实 SBOM 归档后补齐内容级绑定校验。

---

## 5. deploy 脚本用法与自测结果

### 5.1 `deploy/supply-chain-gate.py`

```bash
python3 deploy/supply-chain-gate.py --record deploy/tests/fixtures/supply-chain/record.good.json \
  --config deploy/supply-chain-gate-config.example.json --json-out report.json   # 期望 exit 2 (PENDING，签名离线不可验)
python3 deploy/supply-chain-gate.py --record deploy/tests/fixtures/supply-chain/record.good.json \
  --config deploy/supply-chain-gate-config.sig-optional.example.json             # 期望 exit 0 (PASS，签名非必需)
python3 deploy/supply-chain-gate.py --self-test                                  # 期望 exit 0
```

自测结果（`deploy/tests/results/`，已实跑）：`--self-test` = **47 checks / 0 failures**（覆盖 digest 坏/`digest_evidence` 省略与 `null`、签名缺/null/空路径/空或非字符串 `key_ref` 与 `blob_ref`/0 字节/未绑定 blob/多条目聚合、离线 PENDING、漏洞严重级 Unknown/Catastrophic/缺失/空白/超阈值/省略 `thresholds` 默认 `critical=0,high=0`、matches 非法类型、SBOM 格式/schema/`artifact_ref` 缺失/null/不符、路径穿越与绝对路径、`digest_evidence` 非对象、`manifest_json` SHA 匹配与失配、重复键与顶层非对象 JSON、config 未知键/`scanners`/阈值 bool/负/字符串/拼写错误）。

### 5.2 `deploy/mars-egress-probe.py`

```bash
python3 deploy/mars-egress-probe.py --validate-config deploy/mars-egress-config.json   # 期望 exit 0（pin 一致）
python3 deploy/mars-egress-probe.py --plan --config deploy/mars-egress-config.json     # 打印 Mars 规程
python3 deploy/mars-egress-probe.py --normalize <results-dir> --config deploy/mars-egress-config.json
python3 deploy/mars-egress-probe.py --self-test                                        # 期望 exit 0
```

自测结果：`--self-test` = **27 checks / 0 failures**（PASS/FAIL/PENDING 归一化矩阵、伪造/篡改 pin/阶段/`probe_phase.overall`/伴随证据/空 case/坏 `deny_evidence` schema/空或畸形 `deny_events` 与 `case_id` 交叉核对/缺失 `summary_denied_count_delta`/伪造仓库 pin/phase2 退出码/损坏与数组报告拒绝、配置校验与类型混淆/`\u0000`/`expect_policy_digest` 一致性、`real_host`/attestation 一致性）；`--validate-config` 对真实 pin 的探针/白名单 sha256 及计算出的 `expect_policy_digest` 全部一致，`real_host=false` 与 `attestation.status='pending_mars'` 一致（预期）。

### 5.3 离线自测总纲

`deploy/tests/run-m2-gates-self-tests.sh`（本机可重复、幂等、离线）实跑 **8 断言 0 失败**：supply-chain `--self-test`（47）、4 条 CLI fixture 退出码、mars-egress `--self-test`（27）、mars-egress `--validate-config`、以及 `deploy/tests/test_m2_gates_cli_adversarial.py`（**71 checks / 0 failures**，覆盖 r1 B1–B5 / M1–M5 / Minor、r2 B1–B2 / M1–M3 / Minor 与 r3 M4 / m1 全部 CLI 级对抗回归及真实 M1 容器证据 `PENDING(2)` 兼容性）。结果落 `deploy/tests/results/results.txt` 与 `summary.json`。

### 5.4 `deploy/m2-gates-checklist.json`

新增独立清单（**未改** `production-checklist.json` 既有 schema），按四 gate 记录状态/证据引用/待复验项，供 M2 gate 判定与 Mars 复验勾稽。

---

## 6. 未验证项与待 Mars 复验（汇总）

1. **强隔离（gVisor/Kata/UVM）未评估实测**（§1.4-1）——决定普通容器是否足够的关键证据缺失。
2. **服务器侧 secret-ref 解析注入代码未实现**（§2.4）；Runner toolhost 审批/租约未接线（docs/21 §1）。
3. **Mars 真机/生产网络强制点出口复验未做**：M1 隔离容器证据不升级为生产证据（§3.4）。
4. **镜像签名/SBOM/漏洞报告未产出**：真实生产镜像 sign/scan/归档为后续项（§4.5）。
5. evaluate 环境的诚实边界：`mars-egress-probe.py` 的归一化无法密码学证明「探针确在 Mars 执行」，依赖容器外强制点日志 + Owner attest（沿用 docs/18 §2.3 残留风险）。

## 7. 文件清单与提交

新增文件（本任务）：

- `docs/24-m2-security-gates.md`
- `deploy/supply-chain-gate.py`、`deploy/supply-chain-gate-config.example.json`、`deploy/supply-chain-gate-config.sig-optional.example.json`
- `deploy/mars-egress-probe.py`、`deploy/mars-egress-config.json`
- `deploy/m2-gates-checklist.json`
- `deploy/tests/run-m2-gates-self-tests.sh`、`deploy/tests/test_m2_gates_cli_adversarial.py`、`deploy/tests/results/{results.txt,summary.json}`、`deploy/tests/fixtures/supply-chain/*`

本地提交序列见 `git log --oneline`（本文件落盘后的 docs 提交与脚本提交）。工作树仅含上述新增文件；`git status` 无 `.qoder/`、`.workmux*` 等本地工具配置。
