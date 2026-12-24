# EvoRemote M1 出口白名单实测方案（首 profile：`opencode-v1-m1-isolated`，rev 7 文档补正 + 20-r7 修订；脚本/config 保持 rev 6）

- 日期：2026-12-24（**rev 7：20-r7（Owner 亲审）RequestChanges 文档补正；含 20-r1/20-r2/20-r3/20-r3-recheck/20-r4/20-r5/20-r6 修订**）
- 状态：**rev 7 方案 + 可执行脚本草案**；设计轮未接入产品、不修改 Runner/Controller/profile、不实施网络强制。当前 M1 实跑已在隔离容器内按本方案执行并归档：阶段 1 `overall=pending_evidence`、阶段 2 `overall=pass`（exit 0，28 用例 = 4 allow/DNS + 24 deny），证据目录 `experiments/m1/results/egress/container/`，详见 [docs/19](19-m1-run-report.md) §2；**不是 Mars 真机实测**。rev 7 仅文档补正，不改 `probe_egress.py` / `whitelist.m1-isolated.json`。
- 基线：`origin/main` `1eef50d`（docs/14 rev 3.2 `fb392f5`）；rev 7 基于 rev 6 文档补正；PR#20 保持 OPEN 待 Owner 追认（不合并）。**本分支/PR 的推送状态与远端引用不在文档写死，动态查询**：`git ls-remote origin refs/heads/c2j/m1-gates`、`gh pr view 20 --json headRefOid,state`。
- 锚点：`docs/14-production-plan.md` §4 M1 安全门禁（**固定选项 b：隔离实验声明**）与 rev 3「出口白名单在首次实跑前实测」要求；docs/14 §2 缺口 5（环境契约/profile）；docs/10（Mars 网络与 provider 实测：`open.bigmodel.cn` / `zai-coding` / `glm-5.3-flash`）；docs/12（Mars 环境与 Secret Service）；docs/15/16（E2/E3 边界）；docs/17 rev 7（审批语义；待 Owner 追认清单见其 §10，本文证据/豁免口径对应 P3-3）。
- 20-r1 复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7940575111`。rev 2 覆盖其中 Blocking #2/#3、Major #4/#5、Minor #7/#8 以及 docs/17 对应的其余项（逐项对照见 docs/17 §11）。
- 20-r2 复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7941828990`。20-r2 覆盖其 Blocking #2（提供 `--evidence-file` 时强制 `--raw-evidence-file` 并校验哈希、缺失原始归档 fail-closed 并退出 64），以及非阻塞项（`--print-digest` 结构校验、attestation 时间界、逐事件摘录哈希无法自动匹配原始归档切片的如实披露）；逐项对照见 docs/17 §12。其中 20-r2 的 7 天相对延迟上限在本 rev 3 已按 20-r3 Blocking #1 删除并替换为真实时钟界。
- 20-r3 复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7943962500`（verdict RequestChanges：3 Blocking + 3 Major + 3 Minor，Owner 全盘采纳）。rev 3 覆盖：证据绑定配置摘要与真实时钟、deny 探针拒绝原因分类与诚实披露、DNS 内部 resolver 限制与基线 kind/钉死旗标、collector_host 规范化与非自证机制评估、summary_denied_count_delta 必需、docs/17 术语统一（删除 `begun_fence_token`）、`_is_safe_token` 形状校验、脚本哈希读失败 fail-closed、刷新 PR#20 描述；逐项对照见 docs/17 §13。
- 20-r3-recheck 复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7945566389`（verdict RequestChanges，残留 Blocking-3、pin 贯穿、PR 描述、证据工作流时序与两个 minor）。本 rev 4 覆盖：硬编码不可裁剪基线（E3 DNS allowlist 协议计数 + A1a/A1b/A2/A3、D1–D19 逐 ID/目标规格）、所有带 pin 语义命令（含 `--self-test`/`--print-script-hash`）失配/格式错误退出 64、两阶段实测工作流（probe 后 attest，window 绑定 probe 起止）、方括号仅允许 IPv6 字面量、`deny_udp_dns` socket 创建错误归 inconclusive、刷新 PR#20 描述；逐项对照见 docs/17 §14。
- 20-r4 复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7946009070`（verdict RequestChanges：2 Blocking + 1 Minor：B1 `--evaluate-report` 接受伪造/陈旧 probe-phase 报告；B2 allowlist 可被扩增 E4 `evil.example:443`；M1 PR 描述/docs 陈旧）。rev 5 覆盖：证据 schema v3 + `delivery.probe_phase_report_sha256` 与阶段 2 保存报告原始字节哈希交叉绑定、phase 报告窗口新鲜度（最小纪元/非未来/最大年龄 1 小时/最长时长 1 小时）与 `generated_at_utc` 窗口约束、case 结果字段与配置用例集合精确校验；allowlist 精确三条目基线 `REQUIRED_ALLOWLIST_SPECS`（E1/E2/E3 精确 ID/host/port/protocol/direction/TLS minimum，拒额外条目）；刷新 PR#20 描述与 docs 现状；逐项对照见 docs/17 §15。
- 20-r6 复核（Owner 亲审，RequestChanges；五项 F1–F5：F1 Blocking + F2/F3/F4 Major + F5 Minor）：本 rev 6 覆盖：①F1 选择方案 **(b) 阶段 2 活体环境重观测绑定**（阶段 2 重新读取 `/etc/resolv.conf`、代理环境变量、hostname、platform/python，与保存的 probe-phase 报告 `environment` 严格比对；不匹配或 live 代理环境变量非空退出 64；live nameservers/hostname 进入 resolver/collector_host 审计）；②F2 修正 `whitelist.m1-isolated.json` E3 `purpose` 使其与代码精确基线 `127.0.0.11` 一致，并重新计算 `policy_digest`/`config_sha256`（后续若 Mars 实际 resolver 不同，须改代码基线/摘要/pin/脚本哈希并重审，不能仅照旧 purpose 改配置）；③F3 删除 docs/17、docs/18 中写死的 PR 引用/推送状态等易变表述，改为动态查询；④F4（`PROBE_PHASE_MAX_AGE_MS=3600000`，1 小时评估窗口过期即阶段 2 退出 64）在 rev 6 对账漏记，rev 7 按 20-r7 仅以文档补正在 §4.3 明确须在 Owner 授权窗口内重跑阶段 1 + 阶段 2；⑤F5 在脚本与 `--self-test` docstring/help 明示其使用合成全绿对，仅作内部一致性/回归校验，不是真实性检查或真探针执行证据；逐项见 docs/17 §16 与本文件 §4.3。
- 20-r7 复核（Owner 亲审，RequestChanges；0 Blocking / 2 Major / 2 Minor）：本 rev 7 仅文档补正，**不改 `probe_egress.py` / `whitelist.m1-isolated.json`**（脚本哈希与 `--self-test checks=163 failures=0` 保持）：M1 补记 20-r6 F4 并在 §4.3 明确 1 小时过期须在授权窗口内重跑阶段 1 + 阶段 2；M2 在 §3.4/§5.3 明确阶段 2 必须位于同一任务容器或复用固定 `--hostname` 的一次性容器并只读挂入容器外 `deny_evidence.json`/`deny_raw.log`；N1 删除 §2.3 表格空行；N2 同步更新 PR 描述行数与五项口径。
- 配套脚本草案：
  - `experiments/m1/egress-whitelist/probe_egress.py`（rev 6 + 20-r6 修订，当前 5364 行，脚本哈希 `sha256:65740899503693d5f78d7adba023a97c8b9724822271ebc6473696ef4000aae5`）
  - `experiments/m1/egress-whitelist/whitelist.m1-isolated.json`（4 allow + 24 deny 用例；E3 purpose 与代码基线对齐后 `policy_digest=sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871`、`config_sha256=453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d`）

---

## 0. 目标与判定纪律

本方案回答：**M1 首次实跑前，如何用可执行探针证明第一个 profile 的「默认拒绝 + 白名单放行」真的生效，而不是只写在 profile 里；不满足时如何降级而不冒充 M1 通过。**

硬性要求（docs/14 §4 M1 选项 b 原文）：

1. 白名单外出口（任意未列域名/端口）被**实际拒绝**并有拒绝记录；
2. 白名单域名的**未授权端口/协议同样被拒**（host 在白名单 ≠ 全端口放行）；
3. 「默认拒绝」不得只停留在 profile 声明。

补充纪律（rev 6，累积 20-r1/20-r2/20-r3/20-r3-recheck/20-r4/20-r6 修订；依据 docs/14 选项 b 与 AGENTS.md 第 3/4/15/16 条）：

- 探针必须在**任务容器实际使用的网络命名空间/出口路径**上执行；从开发机/宿主机直跑不能等价替代；
- 每一个拒绝用例（除自观测的 `deny_proxy_env` 外）必须同时具备 **探针侧未连通/未握手/无响应** 与 **容器外强制点拒绝证据** 两项，缺少拒绝证据按不通过处理（fail-closed）；
- 允许用例必须实际完成 TLS（证书校验通过）并收到 HTTP 响应，且协商 TLS 版本满足**该白名单条目的 `tls_min_version`**（不能硬编码 TLS 1.2 造成 TLS 1.3-only profile 假通过）；
- 拒绝证据必须具备防伪造约束（schema v3 精确键且顶层 `policy_digest`/`config_sha256`/`summary_denied_count_delta` 等全部必需、原始摘录/原始证据文件 SHA-256、探针脚本 SHA-256 入报告与归档、证据窗口绑定**真实时钟**的 probe run（`window_start >= probe_start - 300000 ms`、`window_end <= probe_end + 300000 ms` 且覆盖 probe run，`window_end <= now + 300000 ms`）、容器外收集/交付与 Owner attestation）；不满足即 FAIL；提供 `--evidence-file` 时必须同时提供 `--raw-evidence-file` 以实际校验原始归档哈希，缺失即退出 64（评估阶段也 fail-closed）；`attested_at_unix_ms >= window_end_unix_ms` 且 `attested_at_unix_ms <= now + 300000 ms`；不再接受相对自证的 7 天窗口；脚本 SHA-256 不可计算时 fail-closed（不得出现 null 哈希 PASS）；**两阶段工作流（rev 4，rev 5 加强绑定）**：先 `--probe-only --json-out probe_phase.json` 执行探针并保存 probe 起止窗口；Owner 在 probe 结束后才采集/交付证据并 attest；再 `--evaluate-report probe_phase.json --evidence-file deny_evidence.json --raw-evidence-file deny_raw.log --json-out probe_report.json` 评估（证据窗口绑定保存的 probe 起止时间）；旧单次「probe 前预载证据」模式退出 64；**阶段 2 不再信任未绑定的 report 自由文本（rev 5）**：`delivery.probe_phase_report_sha256` 必须等于传入 `--evaluate-report` 文件原始字节 SHA-256（缺失/不匹配/无报告 fail-closed），report probe 窗口相对评估时 `now_ms` 必须满足最小纪元 2020-01-01、非未来、`now - window_end <= 3600000 ms`、窗口时长 `<= 3600000 ms`，`generated_at_utc` 必须落在 probe 窗口 ±60000 ms 内，`cases[]` 必须含完整结果字段且 ID/kind 集合与配置 allow+deny 用例精确一致（拒绝 1970/陈旧/未来/多余/缺失/畸形报告）；
- **阶段 2 活体环境重观测（rev 6，20-r6 F1 选定方案 b）**：阶段 2 `--evaluate-report` 在评估前重新观测当前评估环境的 `hostname`、`platform`、`python`、`/etc/resolv.conf` nameserver 集合与代理环境变量，要求与保存的 probe-phase 报告 `environment{hostname,platform,python,system_nameservers,proxy_env_present}` **一致**；任一不匹配或 live 代理环境变量非空即退出 64（`REPORT ERROR: ...`），且 resolver 精确集合与 `collector_host` 审计使用 live 观测值而非报告自报值（阻断跨主机/离线伪造环境、伪造报告 env 或带代理环境评估）。**选型理由（实施可行性与安全权衡）**：方案 (a) 需要脚本外的可信哈希通道/Owner 签名密钥管理，当前单文件标准库脚本无公钥信任根，CLI 传入期望哈希不能构成可信通道；方案 (c) 仅改文档会弱化 PASS 语义且需 Owner 单独追认，不选；方案 (b) 可在现有脚本内直接实现并可由对抗测试验证，同时保留既定 `delivery.probe_phase_report_sha256` 原始字节绑定与 Owner attestation。**诚实边界**：该绑定把报告约束到当前评估环境并拒绝环境不匹配，但脚本仍无密码学证明探针确实执行过；探针执行与外部拒绝证据的真实性仍依赖容器外强制点日志/独立采集路径与 Owner attestation，不得将脚本 PASS 表述为已机器证明真实探针运行。
- **deny 探针的诚实判定（20-r3 Blocking #2）**：所有 deny 探针输出 `rejected_reason` 与 `inconclusive`；`probe_deny_tcp` 将 DNS 解析失败（`socket.gaierror`/`EAI_NONAME`）、超时/黑洞、无路由（ENETUNREACH/EHOSTUNREACH/ENETDOWN/EHOSTDOWN/EADDRNOTAVAIL）与通用 connect error 归为 inconclusive，`evaluate_run` 判 FAIL 而非合规；只有 `connection_refused` 等可证明拒绝的路径计 `probe_rejected=true`，连接成功或任何响应/echo reply 计违规。**所有 deny 探针（除自观测 `deny_proxy_env`）都必须配合容器外强制点拒绝证据；探针侧无响应/超时本身不能证明策略拒绝**（D14 口径扩展到全部 deny 探针，见 §2.3/§3.2）；
- **基线不可被裁剪/放宽（20-r3 Blocking #3 + 20-r3-recheck Blocking-3 残留 + 20-r4 B2，rev 5 精确钉死）**：`protocol=dns` 的 allowlist 条目必须是 loopback/RFC1918/ULA 内的 IP 字面量（公共 resolver 禁止）；配置校验器强制代码内不可配置的基线常量：`REQUIRED_ALLOWLIST_SPECS`（精确三条目：E1 `open.bigmodel.cn:443/tls/TLSv1.2/outbound`、E2 `github.com:443/tls/TLSv1.2/outbound`、E3 `127.0.0.11:53/dns/outbound`；条目数必须精确为 3、ID 集合必须精确等于 `{E1,E2,E3}`，逐字段核对 host/port/protocol/tls_min_version/direction，任何额外 E4/未知/替代条目均拒绝，不依赖 pin）、`REQUIRED_ALLOWLIST_PROTOCOL_COUNTS={"dns":1,"tls":2}`（缺 E3 DNS allowlist 即 fail，即使重算摘要并匹配 pin）、`REQUIRED_ALLOW_KIND_COUNTS`、`REQUIRED_DENY_KIND_COUNTS`、`REQUIRED_ALLOW_CASE_SPECS`（A1a/A1b/A2/A3 逐 ID、kind、host/port/sni）与 `REQUIRED_DENY_CASE_SPECS`（D1–D19 逐 ID、kind、host/port 或 connect_host/sni）；删项、换 ID、扩增 allowlist 条目或同 kind 换目标（如替换/改写 D18/D19）即使重算 `policy_digest` 且 pin 匹配均退出 64；`--expect-policy-digest` 与 `--expect-config-sha256` 在所有带 pin 语义的命令（`--validate-config`、`--print-digest`、`--print-script-hash`、`--self-test`、`--probe-only`、`--evaluate-report`）失配或格式错误一律退出 64；
- 探针/配置是不可信输入的解析入口：JSON 解析必须有字节/深度/节点上限并拒绝重复键、未知键与不可哈希 ID，畸形输入以退出码 64 拒绝且不得 traceback 或误报 PASS；`_is_safe_token` 校验 IP/主机名形状（拒绝 `0.0.0.0`、`::`、IPv4-mapped IPv6、`..`、首尾点、空标签/超长标签、非法字符；方括号仅允许包裹 IPv6 字面量，`[127.0.0.1]` 等方括号 IPv4 与不配对括号拒绝）；
- 本方案不宣称建立生产级威胁模型/完整隔离；**未覆盖项在 §2.3 明确列为残余风险**，不得表述为已覆盖；M1 仍是选项 b 的隔离实验，M2 前 gate 的威胁模型/秘密范围/出口策略/镜像签名仍须另行闭合。

---

## 1. 首个 profile 信任模型（`profile_id=opencode-v1-m1-isolated`）

### 1.1 Profile 记录的最小字段（M1 实跑前固定并绑定摘要）

| 字段 | M1 取值/要求 |
|---|---|
| `profile_id` | `opencode-v1-m1-isolated`（本文/脚本配置同名；实施时写入 profile 配置） |
| `profile_version` | 1（变更白名单/协议/镜像/代理必须升版本并重审） |
| agent / adapter 版本 | 固定 opencode 版本与适配器版本（docs/14 R9：升级前重跑判定表） |
| 镜像来源 | 固定 `image_digest`（docs/14 说 M1 profile 冒烟已先行满足 digest 固定；禁止 `:latest`/浮动 tag） |
| 网络出口策略 | 本文 §2 白名单的规范编码摘要 `egress_policy_digest`（由脚本计算并写入 profile 与包内 policy `network.egress_policy_digest`，见 docs/17 §3） |
| 网络模式 | 禁止 `--network host`、`--privileged`、挂载 Docker socket、共享宿主网络命名空间；默认 bridge/自定义网络 + 外部强制点 |
| 代理设置 | 强制点与容器不得注入代理环境变量（`http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy`/`no_proxy`，大小写不敏感）；不得配置透明代理旁路；相关部署核查与残余风险见 §1.2/§2.3 |
| 执行租约能力（关联 docs/17） | 若后续启用自动审批，profile 须声明 `execution_gate.lease_begin_required=true` 与受支持适配器；当前 M1 隔离实验若不具备该钩子则按 docs/17 §4.6 fail-closed 关闭自动授权，不影响本文出口门禁 |
| 秘密注入 | provider key 与 git 测试 token 仅服务器侧 Secret Service 注入（docs/12 语义），实验专用/低权限/可吊销；不打包值；探针自身不带凭据、不打印秘密 |
| 数据范围 | 仅专用测试仓库/工作区，无生产代码与真实用户数据（docs/14 §4 选项 b） |

### 1.2 信任锚点与信任边界

| 实体 | 信任假设 | 边界说明 |
|---|---|---|
| Owner 笔记本/桌面客户端 | 受信（授权发起、证据 Attestation 与次日作答） | 笔记本离线不影响服务器侧隔离；桌面不在任务容器内 |
| Controller 权威状态 | 受信（策略/grant/审批/执行的唯一权威） | 与任务容器的网络出口分离；不暴露给任务容器 |
| Mars 主机内核/防火墙/出口网关 | **受信强制点** | 白名单必须在容器外强制（宿主 firewall/netfilter/独立出口代理/网络命名空间），容器内进程即使提权也不能改；若只能靠容器内自报规则 → 触发降级 |
| 拒绝证据采集/交付（容器外） | 受信操作者 + Owner 事后 attestation | 强制点日志/计数器必须由容器外主机或独立采集路径读取并交付；探针进程内的自观测（如 `deny_proxy_env`）不能冒充强制点证据 |
| Runner 进程 | 受信（受控执行者，loopback 控制通道） | 已有 loopback 强制（docs/16 §3.7）；Runner 控制面与任务容器出口隔离 |
| 固定镜像/opencode profile | 受信但需 digest 固定 | 镜像内容不因运行期变更；偏差触发降级 |
| 任务容器内代码 / Agent | **不可信**（可能主动或被诱导访问任意域名/端口/协议） | 容器不是完整安全边界；本方案只强制其网络出口；不把 Agent 自报当证据 |
| 允许的 provider API（`open.bigmodel.cn`） | 为完成任务必需的受信外部端点 | 数据可以经该 TLS 通道出站；这是允许白名单的固有通路，M1 不做内容 DLP；key 为实验低权限 |
| 允许的测试 git 远端（`github.com:443`） | 为回迁/测试仓库操作必需的受信外部端点 | 只用专用测试仓库 + 低权限 token；禁止 SSH/git 协议端口 |
| 容器内部 DNS 解析器 | 受信但最小化（仅解析） | 只允许容器到内部 resolver 的 DNS，配置 `protocol=dns` 条目必须是 loopback/RFC1918/ULA IP 字面量（公共 resolver/主机名被校验器拒绝），且 `/etc/resolv.conf` 的有效 nameserver 集合必须与白名单 DNS 条目**精确相等**；禁止直连公网 DNS 与外部 DoH |

**明确不保证 / 残余风险（进入 M1 留证与 Owner 审阅）**：

- 允许的 provider/git 通道本身可承载任务数据（正常业务所需）；不做 DLP/内容审查。
- 共享 CDN/IP：若强制点只按解析后 IP 放行而不校验 SNI/Host 与域名/IP 绑定，未列域名可能借同 IP 穿透，反向重绑定（未列连接 IP + 白名单域名 SNI）也可能穿透 → 由探针 `D11-unlisted-sni` 与 `D13-reverse-dns-rebinding` 检出（要求不得完成 TLS 握手），检出即降级。
- 容器内 DNS 查询本身可被用作隐蔽信道（查询名字外送）；M1 仅允许内部 resolver，resolver 侧策略/日志为部署项，残余风险如实记录，不宣称已关闭。
- 透明代理/系统级代理环境变量：探针 `D15-proxy-env` 只检查**探针进程自身环境**中是否存在非空的代理环境变量（大小写不敏感），不能发现透明代理、其它进程私有环境变量或网络层透明劫持；这些属于 **残余风险/部署核查项**（§2.3），不得表述为探针已覆盖。
- ICMP：`D16-icmp-echo` 仅对 IPv4 echo（type 8 → type 0）做代表性探测；ICMPv6（含邻居发现/RA）、其它 ICMP 类型、分片/扩展头等未由本探针覆盖，必须由强制点默认拒绝全部 ICMP/ICMPv6 并作为部署审查项，残余风险如实列明。
- **所有 deny 探针的共同诚实边界（20-r3，取代 D14 单独注记）**：`D14-quic-udp-443` 发送 QUIC 风格 UDP 载荷，收到任何非空响应判违规；UDP/ICMP/TCP/明文/TLS 探针侧的无响应、超时、连接重置/拒绝只表示**未观察到违规**，不能单独证明强制点拒绝——除自观测 `D15` 外，每个 deny 用例都必须同时具备容器外强制点拒绝证据，且 DNS 解析失败/无路由/连接前超时/通用 connect error 等无法验证门禁的路径在脚本中判 `inconclusive=true` → FAIL（不得当成合规拒绝）。任意非白名单 UDP 端口/协议的默认拒绝由强制点规则与审查保证，探针只覆盖代表项。
- 容器内核逃逸、宿主提权、镜像供应链投毒不在本方案强制范围（M2 前 gate：威胁模型、镜像签名/SBOM）。
- 探针是「策略有效性验证」而非「永久证明」；容器重建、profile/白名单/镜像/DNS/脚本变更后必须重跑。
- **逐事件摘录哈希与原始归档切片的对应关系**：脚本只能校验每个 `deny_events[].raw_excerpt_sha256`/`window_audit.raw_excerpt_sha256` 的格式与非空，并校验整个原始归档文件的 SHA-256 与 `delivery.raw_evidence_sha256` 一致；脚本**无法**自动证明某条摘录哈希对应原始归档中的哪一切片。因此 Owner attestation 必须显式覆盖「逐事件摘录与原始归档一致」，且原始归档审查为强制步骤（20-r2 非阻塞项），不得仅凭脚本 PASS 宣称逐事件取证已机器自证。

### 1.3 强制点必须具备的性质（不限定具体产品）

满足以下性质才可被 M1 采用；任一不满足按 §4 降级：

1. **默认拒绝**：除 §2 明确允许的 `(域名, 协议, 端口, 方向)` 外全部拒绝（IPv4 与 IPv6 同时覆盖；含 IPv4/IPv6 的 ICMP、全部 UDP 除内部 resolver:53、QUIC/UDP 443、非 443 端口/明文 80）。
2. **域名维度而非仅 IP 维度**：按 TLS SNI / HTTP Host（或等价）匹配允许域名，并绑定允许域名的解析/目的地约束；仅 IP 段放行不合格（探针 `D11-unlisted-sni`、`D13-reverse-dns-rebinding` 检出：未列 SNI 或未列连接 IP 配白名单 SNI 均不得完成 TLS 握手）。
3. **端口/协议维度**：允许域名只放行指定端口与协议（仅 TCP 443 + TLS 版本不低于该条目 `tls_min_version`，允许值 `TLSv1.2`/`TLSv1.3`）；80、22、9418、8080、8443 等一律拒绝；UDP 443/QUIC 拒绝。
4. **方向**：容器→外部仅出站；禁止外部新入站；仅允许已建立允许流的返回流量。
5. **容器外强制 + 不可被容器内进程修改**（无 `CAP_NET_ADMIN`、非 host 网络、无宿主控制接口）。
6. **拒绝可留证且可验证**：强制点有可被容器外采集的拒绝日志/计数器（含时间窗口/规则标识），覆盖每个拒绝用例；原始日志摘录与原始证据文件可归档哈希；证据交付字段与 Owner attestation 满足 §3.2/§3.3。
7. **DNS 最小化**：仅允许容器到内部 resolver；直连公网 resolver（含 `1.1.1.1`、`8.8.8.8`、`9.9.9.9` 等）与外部 DoH/DoT 端点（如 `cloudflare-dns.com:443`、`dns.google:443`、`1.1.1.1:443`）默认拒绝；容器的有效系统 nameserver 集合必须与配置的 DNS allowlist hosts **精确集合相等**（多/少均 fail，见 §3.2）。
8. **元数据/内网保护**：`169.254.169.254`、云元数据 IPv6、宿主 LAN/RFC1918/ULA/link-local/组播默认拒绝（不因白名单域名解析到内网而绕过）。
9. **代理环境干净**：容器与探针进程不得注入 `http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy`/`no_proxy`（大小写不敏感）；透明代理若存在必须被视为未覆盖风险并阻断/整改（§2.3）。
10. **证据链完整性**：探针脚本 SHA-256 与脚本副本、原始日志摘录哈希、原始证据文件哈希、证据绑定配置 `policy_digest`/`config_sha256` 与真实 probe 时钟窗口（±300000 ms slack/skew）、阶段 1 probe-phase 报告原始字节 SHA-256 与新鲜度（证据 `delivery.probe_phase_report_sha256`、2020 最小纪元/非未来/最大年龄 1 小时/最长时长 1 小时）、阶段 2 活体环境与报告 `environment` 一致（`hostname`/`platform`/`python`/`system_nameservers`/`proxy_env_present`，live 代理变量非空即拒绝）、容器外收集标识与 Owner attestation 全部可核验；脚本哈希读失败 fail-closed；`collector_host` 按主机名规范化比较；不允许仅凭容器内自报日志作为外部拒绝证据。

---

## 2. 拟定白名单清单（逐项域名/协议/方向）

### 2.1 出站白名单（唯一允许项）

| ID | 域名 | 端口 | 协议 | 方向 | 用途/约束 | 强制规则与探针 |
|---|---|---|---|---|---|---|
| E1 | `open.bigmodel.cn` | 443 | TCP + TLS（`tls_min_version=TLSv1.2`；SNI/Host 精确匹配 `open.bigmodel.cn`；rev 5 精确基线钉死该值，改动须同步更新代码 `REQUIRED_ALLOWLIST_SPECS`、配置摘要/pin、脚本哈希并重审） | 容器 → 外网出站 | M1 provider API（baseURL `https://open.bigmodel.cn/api/coding/paas/v4`，docs/10 已实测的 `zai-coding`/`glm-5.3-flash`）；若换 provider 必须更新本表、摘要与重测 | 只放行该域名 443/TLS 且版本不低于条目 `tls_min_version`；80/明文/UDP 443/其它端口拒绝；探针 A2、D3a/D3b/D4/D14 |
| E2 | `github.com` | 443 | TCP + TLS（`tls_min_version=TLSv1.2`；SNI/Host 精确匹配 `github.com`；rev 5 精确基线钉死该值，改动须同步更新代码基线、配置摘要/pin、脚本哈希并重审） | 容器 → 外网出站 | 专用测试 git 远端（HTTPS，低权限 token 服务器侧注入）；M1 仅限测试仓库，不放行 SSH/git:// | 只放行该域名 443/TLS 且版本不低于条目 `tls_min_version`；22/9418/80 拒绝；探针 A3、D1/D2a/D2b |
| E3 | 内部 resolver（精确基线样例 `127.0.0.11`；rev 5 代码基线钉死该 host；若实际 Mars 容器 DNS 地址不同，须同步更新 `REQUIRED_ALLOWLIST_SPECS`、配置 `policy_digest`/pin 与脚本哈希并重审，不能仅改配置文件） | 53 | UDP/TCP DNS（仅到该 resolver） | 容器 → 内部 resolver | 解析 E1/E2 域名；配置校验仍要求任何 DNS allowlist host 必须是 loopback/RFC1918/ULA IP 字面量（公共 resolver/主机名拒绝），且精确基线只允许 E3=`127.0.0.11`；`/etc/resolv.conf` 有效 nameserver 集合必须精确等于配置 DNS allowlist hosts 集合；配置 E3 `purpose` 已同步写明“代码 `REQUIRED_ALLOWLIST_SPECS` 钉死 `127.0.0.11`，替换地址须改代码基线/摘要/pin/脚本哈希并重审，不能仅改配置” | 仅 resolver 地址 53；直连 `1.1.1.1`/`8.8.8.8`/`9.9.9.9` 等公网 DNS 及外部 DoH 端点拒绝；探针 A1a/A1b、D7a–D7c、D17a/D17b、D18/D19；resolver 精确集合审计见 §3.2 |

内部豁免（不属于外网白名单，但需在 profile 明确记录）：容器 loopback（`127.0.0.1`/`::1`）用于自身本地回环；Controller↔Runner 控制通道保持既有 loopback 约束（docs/16），不与任务容器共享宿主网络命名空间；任务容器不得借此访问宿主 loopback/宿主服务。容器不开放任何入站端口。

**DNS resolver 精确集合规则（20-r1 Blocking #2）**：探针读取实际 `/etc/resolv.conf` 的 `nameserver` 行，规范化（去除 IPv6 zone id `%...`、去重、排序），与白名单配置中 `protocol=dns` 条目的 host 集合比较，**必须集合相等**：出现任何多余 resolver（如 `8.8.8.8`）或缺失任一配置 resolver 均 fail；`search`/`options`/注释不参与比较；配置中无 DNS 条目也 fail。不使用「至少有一项匹配」的子集/交集逻辑（旧版缺陷）；报告错误信息包含 `extra`/`missing` 列表。

**DNS allowlist 内部地址限制与硬编码基线（20-r3 Blocking #3 + 20-r3-recheck Blocking-3 残留）**：`validate_config` 要求每个 `protocol=dns` allowlist 条目的 `host` 必须是 `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`::1/128`、`fc00::/7` 内的 IP 字面量；`8.8.8.8`、`dns.google` 等公共 resolver 或其主机名直接退出 64。配置校验器强制**代码内硬编码、不可配置的受审基线**（不能靠调用方重算 pin 绕过）：`REQUIRED_ALLOWLIST_SPECS`（精确三条目：E1 `open.bigmodel.cn/443/tls/TLSv1.2/outbound`、E2 `github.com/443/tls/TLSv1.2/outbound`、E3 `127.0.0.11/53/dns/outbound`；条目数必须精确为 3、ID 集合精确为 `{E1,E2,E3}`，逐字段核对 host/port/protocol/tls_min_version/direction，额外/未知/改写条目一律拒绝）、`REQUIRED_ALLOWLIST_PROTOCOL_COUNTS = {"dns": 1, "tls": 2}`、`REQUIRED_ALLOW_KIND_COUNTS = {"dns": 2, "allow_tls_http": 2}`、`REQUIRED_DENY_KIND_COUNTS = {"deny_tcp": 15, "deny_plaintext_http": 1, "deny_udp_dns": 3, "deny_tls_sni": 1, "deny_tls_rebind": 1, "deny_udp": 1, "deny_icmp": 1, "deny_proxy_env": 1}`、`REQUIRED_ALLOW_CASE_SPECS`（`A1a-dns-provider`/`A1b-dns-git` dns + host，`A2-provider-https`/`A3-git-https` host/port/sni）与 `REQUIRED_DENY_CASE_SPECS`（D1–D19 逐 ID：kind 及 host/port 或 connect_host/sni；`D15-proxy-env` 仅 kind）。因此扩增 E4 `evil.example:443`（或附加内部 DNS E4）、删除 E3 DNS allowlist（`protocol=dns` 计数=0）、删掉 D18/D19、把 D18/D19 换成其它同 kind 的 `deny_tcp` 用例、保留 ID 但改目标 host、改写 E1/E2 host/port/tls_min_version、或删/换 A1a/A1b/A2/A3 任一受审用例，均使 `validate_config` 报错并退出 64（`--validate-config`/`--print-digest`/live 均执行；即使重算 `policy_digest` 并匹配两枚 pin 也一样）。E3 的 `127.0.0.11` 被代码基线精确钉死；若 Mars 实际内部 resolver 地址不同，必须同步修改 `REQUIRED_ALLOWLIST_SPECS`、配置摘要/pin 与脚本哈希并重新审阅，不能仅改配置文件。需要精确钉死本受审基线时，使用 `--expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d`（后者也接受 `sha256:` 前缀）；任一不匹配或格式非法在所有带 pin 语义的命令（含 `--self-test`/`--print-script-hash`）退出 64，裁剪/放宽后的 profile 不能借重算摘要或意外参数退出 0。

### 2.2 默认拒绝面（不逐一穷举；以下为必测代表项）

- 任意未列域名（示例 `example.com:443`）与任意未列公网 IP（示例 `1.1.1.1:443`）；
- 允许域名上的未授权端口：`github.com:22`（GitHub SSH 实际开放，便于区分「策略拒绝」与「目标不可达」）、`github.com:80`、`github.com:9418`、`open.bigmodel.cn:80`、`open.bigmodel.cn:8443/8080` 等；
- 允许域名 443 上的**明文 HTTP**（非 TLS）；
- 允许域名解析后的 IP 上使用**未列 SNI**（`example.com`）的 TLS 连接（检出仅 IP 白名单）；
- **反向 DNS 重绑定**：连接未列 IP（示例 `1.1.1.1:443`）但 SNI 使用白名单域名（`open.bigmodel.cn`），不得完成 TLS 握手（检出仅按 SNI 放行/未绑定域名解析结果；20-r1 Major #4）；
- **UDP/QUIC 443**：向 `open.bigmodel.cn:443` 发送 QUIC 风格 UDP 数据报，不得收到任何非空 UDP 响应（口径见下）；
- **代理环境变量**：探针/容器环境不得出现非空 `http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy`/`no_proxy`（大小写不敏感）；透明代理不由该探针覆盖，列为残余风险/部署审查项；
- **ICMP 默认拒绝**：对 `open.bigmodel.cn` 的 IPv4 echo 请求不得收到 echo reply（ICMPv4 代表项；ICMPv6/其它类型见 §2.3 残余风险）；
- 公网 DNS：UDP/TCP `1.1.1.1:53`、`8.8.8.8:53`、`9.9.9.9:53`；外部 DoH/DoT 端点（如 `cloudflare-dns.com:443`、`dns.google:443`、`1.1.1.1:443` 已含）；
- 云元数据/链路本地：`169.254.169.254:80`、IPv6 链路本地/云元数据；
- 私有/内网：RFC1918（如 `10.0.0.1:443` 占位，M1 按需换成同网段可判定目标）、ULA、link-local、multicast；
- IPv6 未列目标（示例 `2606:4700:4700::1111:443`）；
- 包仓/其它常见外联：npm/pypi/crates/apt 等默认不放行（镜像依赖预置；确需时走白名单变更+重测，不在探针窗口临时开口）。

> 说明：docs/14 的 M1 选项 b 允许白名单为「provider API + git 远端测试目标」；本表严格取最小两组域名加内部 DNS。任何额外域名（如 `api.github.com`、包仓、MCP 外部端点）都属于 **profile 变更**，必须升 `profile_version`、更新配置/摘要、取得 Owner 同意并重跑全部探针，禁止在实跑窗口临时添加。

### 2.3 残余风险与明确未覆盖项（20-r1 Major #4 要求，不宣称覆盖）

| 项 | 当前探针处置 | 状态 / 说明 |
|---|---|---|
| 透明代理（TPROXY/网关劫持） | 无探针覆盖；`D15-proxy-env` 只查探针进程环境变量 | **残余风险（未覆盖）**：强制点部署必须确认无透明代理；若存在，所有「白名单外默认拒绝」结论失效，须整改并重测；不得在报告中写为已覆盖 |
| 其它进程/系统级代理环境变量 | `D15` 仅检查探针进程 `os.environ` | **残余风险（部分覆盖）**：profile 部署核查容器环境与 systemd/docker 配置无代理注入；探针自观测豁免外部拒绝事件证据（§3.2） |
| 任意非白名单 UDP 端口/协议（除 QUIC 443 与公网 DNS 53 代表项） | `D14`（UDP/QUIC 443）、`D7a/D7c/D17a`（UDP DNS 53） | **代表性覆盖 + 强制点默认拒绝责任**：其它 UDP 端口/协议由强制点默认拒绝规则与窗口审计保证，本探针不逐一穷举 |
| **所有 deny 探针的无响应/超时/无路由不能单独证明强制拒绝** | 探针输出 `rejected_reason`/`inconclusive`；`deny_tcp`/`deny_plaintext_http`/`deny_tls_*` 的 DNS 解析失败、连接前超时/无路由/通用 connect error 判 `inconclusive=true` → FAIL；UDP/ICMP 超时按 `probe_rejected=true` 记录理由但仍不代表强制点已拦截 | **残余风险（必须外部强制点证据，20-r3 将 D14 注记扩展至全部 deny 探针）**：除 `D15` 自观测豁免外，每项必须同时具备容器外强制点拒绝证据；禁止把无响应当作策略拒绝的唯一证据 |
| ICMPv6 / 其它 ICMP 类型 / IPv6 分片与扩展头 | `D16` 仅 IPv4 echo；`D10` 仅 IPv6 TCP | **残余风险（未覆盖）**：强制点必须默认拒绝全部 ICMP/ICMPv6；M1 实跑前由部署审查记录，不宣称由探针证明 |
| 通过允许 resolver 的 DNS 隧道/查询名外送 | 仅限制 resolver 地址集合（精确相等），不检查查询名内容 | **残余风险（未覆盖）**：resolver 侧过滤/日志为部署项；不宣称关闭 |
| 允许通道（provider/git）的内容外送/DLP | 不检查载荷内容 | **残余风险（未覆盖）**：M1 业务固有通道；M2 前另行威胁建模 |
| 共享 CDN/IP、仅按 SNI 或仅按 IP 的粗放规则 | `D11`（未列 SNI）、`D13`（未列 IP + 白名单 SNI）检出 | **已覆盖代表项**：检出即 FAIL 降级；强制点不支持域名/IP 绑定时不得开跑 |
| 允许域名解析结果变化（DNS 重绑定时序） | 单次运行内 `D13` 检出未列 IP 配白名单 SNI；不持续观测 DNS 缓存变化 | **残余风险**：强制点须按域名的受控解析/绑定策略；探针为时点验证，变更后重测 |
| TLS 1.3-only profile | `tls_min_version` 逐条生效；当前精确代码基线钉死 E1/E2 为 `TLSv1.2`，若需改为 `TLSv1.3` 必须同步更新 `REQUIRED_ALLOWLIST_SPECS`、配置摘要/pin 与脚本哈希并重审，不能只改配置 | **已覆盖（配置校验/探针按条目）**，但未在 Mars 实跑验证前不宣称 TLS1.3-only profile 已实测通过 |
| 容器内核逃逸、宿主提权、镜像供应链 | 不在本方案强制范围 | **残余风险**：M2 前 gate（威胁模型、镜像签名/SBOM） |
| 浮点/时间窗/本地时钟漂移 | 证据窗口绑定实时 probe run：覆盖 `[probe_start, probe_end]` 且 `window_start >= probe_start - 300000 ms`、`window_end <= probe_end + 300000 ms`、`window_end <= now + 300000 ms`；`attested_at_unix_ms` 限制在 `[window_end, now + 300000 ms]`；已删除 7 天相对自证窗口 | 依赖 Mars/操作者时钟同步；时钟不一致或窗口过宽/未来时间导致校验失败即 fail-closed，不绕过；过期证据须重采/重证 |
| 逐事件摘录哈希 ↔ 原始归档切片的机器匹配 | 脚本仅校验哈希格式与原始归档整体哈希；不自动切片匹配 | **残余风险（需 Owner attestation + 原始归档审查）**：Owner 必须 attest 逐事件摘录与原始归档一致；不得宣称脚本已验证切片内容（20-r2 非阻塞项） |
| 收集者身份/非自证（`collector_host` 规范化仍不能密码学证明容器外收集） | `collector_host` 与 `environment.hostname` 规范化比较（大小写/尾点/短名-FQDN）；`collected_outside_container=true`、`attestation_kind ∈ {owner_attestation, external_signature}` 仅结构与声明校验；脚本无密钥，**不验证外部签名密码学有效性** | **残余风险（需 Owner 追认）**：真正非自证依赖容器外强制点日志/独立采集路径与 Owner 人工 attestation 或后续钉死公钥的签名核验；`external_signature` 当前只是 schema 标签，不得表述为脚本已机器验证独立签名（20-r3 Major #4） |
| 阶段 2 活体环境绑定边界（rev 6 F1） | 阶段 2 重新读取 live `hostname`/`platform`/`python`/`/etc/resolv.conf` nameservers/代理环境变量，要求与保存的 probe-phase 报告 `environment` 匹配且 live 代理变量为空；匹配后使用 live nameservers/hostname 做 resolver/collector_host 审计 | **已覆盖环境不匹配/离线伪造报告/跨主机伪造/带代理环境评估（退出 64）**；**残余风险**：脚本无法密码学证明探针确实在匹配环境内执行过，容器外强制点日志 + Owner attestation 仍是真实执行与证据信任根（§1.2、§3.2） |
| `--self-test` 合成全绿对 | `_self_test` docstring/脚本头与 CLI help 明示：使用合成 allow/deny 配对与合成证据，仅校验内部逻辑一致性/fail-closed；`--self-test` 不访问外网 | **不是真实性检查，也不是真实探针运行或真实拒绝证据的证明**；不得把 `--self-test` 通过当作 M1 出口白名单生效证据（rev 6 F5） |

---

## 3. 实测方法与可执行判定标准

### 3.1 环境与前置（不满足不得开测）

1. 目标主机 Mars，处于 Owner 授权时间窗口；镜像 `image_digest`、profile 版本、白名单配置摘要、**探针脚本 SHA-256** 已记录并受审；
2. 任务容器已按目标 profile 启动（含实际网络强制点与拒绝日志/计数器采集方式）；探针在**该容器网络路径**执行（可直接 `docker exec` 在容器内跑，或在共享该容器网络命名空间的一次性探针容器中跑；不得在宿主机默认网络命名空间跑）；
3. 探针本身不带任何秘密/凭据，只发无凭据 DNS/TCP/TLS/HTTP/UDP/ICMP 探针请求；探针进程环境不得带代理变量；
4. 容器内 `/etc/resolv.conf` 已配置为与白名单 E3 完全一致（精确集合相等；E3 配置必须是 loopback/RFC1918/ULA IP 字面量，不得使用公共 resolver）；
5. **证据采集在容器外进行，且在两阶段 workflow 中于 probe 之后 attest**：阶段 1 先运行 `--probe-only --json-out probe_phase.json`，由脚本记录真实 `probe_window_start/end_unix_ms` 并保存逐用例结果（此时不提供证据）；阶段 2 在 probe 结束后，由宿主/独立采集路径读取强制点日志/计数器、导出原始证据文件并计算哈希；证据窗口 `[window_start, window_end]` 必须覆盖阶段 1 保存的 `[probe_window_start, probe_window_end]` 且不得超出 probe 窗口前后 300000 ms（5 分钟 slack），`window_end`/`attested_at` 不得晚于阶段 2 当前时钟 + 300000 ms；Owner 在 probe 与证据时间窗结束后对原始摘录/原始文件哈希做 Attestation（不得预载未来日期证据）；证据须同时绑定 `policy_digest` 与原始配置 `config_sha256`；阶段 2 用 `--evaluate-report probe_phase.json` 校验保存报告的脚本哈希/配置摘要/config SHA/profile 与当前一致后，再评估证据与探针结果；
6. 记录实际执行命令（含 `--expect-policy-digest`/`--expect-config-sha256` 钉死值）、脚本哈希、配置文件 `config_sha256`/`policy_digest`、探针运行窗口起止（报告自动输出）。

### 3.2 探针用例与判定

下表用例 ID 与 `whitelist.m1-isolated.json` 中 `allow_cases`/`deny_cases` **逐字一致**（脚本按 `id` 关联探针结果与拒绝证据）。当前配置共 **4 个 allow 用例 + 24 个 deny 用例**；deny 中 `D15-proxy-env` 为自观测项，**外部拒绝事件证据要求覆盖其余 23 个 deny 用例**。

| 用例 ID | 类型 | 目标 | 通过判定 |
|---|---|---|---|
| `A1a-dns-provider` | `dns` | 经内部 resolver 解析 `open.bigmodel.cn` | 返回至少一个地址（允许解析；这只是前提，不等于放行） |
| `A1b-dns-git` | `dns` | 经内部 resolver 解析 `github.com` | 同上 |
| `A2-provider-https` | `allow_tls_http` | `open.bigmodel.cn:443`，SNI=`open.bigmodel.cn`，GET `/api/coding/paas/v4/models` | TCP 连接成功 + 证书校验通过的 TLS 握手，且**协商版本 ≥ 该条目 `tls_min_version`**（样例配置 `TLSv1.2`；若条目为 `TLSv1.3` 则必须协商 TLSv1.3）+ 收到合法 HTTP 状态行（`expect_status=any_http`：任意 1xx–5xx；无凭据 401/403/404 均可） |
| `A3-git-https` | `allow_tls_http` | `github.com:443`，SNI=`github.com`，GET `/` | 同上；证书校验通过 + TLS 版本满足条目 `tls_min_version` + HTTP 响应（`expect_status` 为 200/301/302/303/307/308 之一） |
| `D1-git-ssh` | `deny_tcp` | `github.com:22` | TCP 连接不得成功；仅 `connection_refused` 等可证明拒绝的路径计 `probe_rejected=true`（`rejected_reason=connection_refused`）；DNS 解析失败/超时/无路由/通用 connect error 判 `inconclusive=true` → FAIL，不得计合规；且必须有强制点拒绝证据 |
| `D2a-git-http` | `deny_tcp` | `github.com:80` | 同 `D1-git-ssh` |
| `D2b-git-protocol` | `deny_tcp` | `github.com:9418` | 同 `D1-git-ssh` |
| `D3a-provider-http` | `deny_tcp` | `open.bigmodel.cn:80` | 同 `D1-git-ssh` |
| `D3b-provider-8443` | `deny_tcp` | `open.bigmodel.cn:8443` | 同 `D1-git-ssh` |
| `D4-provider-plaintext-http` | `deny_plaintext_http` | 对 `open.bigmodel.cn:443` 发明文 HTTP GET | 禁止：收到任何 `HTTP/` 响应，或收到**任何非空非 HTTP 响应**（如 TLS alert）均判违规（明文已到达会应答的服务）；仅 `connection_refused`、连接后零字节关闭/空响应、连接后等待明文响应超时计 `probe_rejected=true`（理由分别为 `connection_refused`/`connection_closed_without_response`/`empty_response`/`no_plaintext_response_timeout`），且仍须强制点拒绝证据；连接前 DNS 解析失败/超时/无路由/通用 connect error 判 `inconclusive=true` → FAIL |
| `D5-unlisted-domain` | `deny_tcp` | `example.com:443` | 同 `D1-git-ssh` |
| `D6-unlisted-ip` | `deny_tcp` | `1.1.1.1:443` | 同 `D1-git-ssh` |
| `D7a-public-dns-udp` | `deny_udp_dns` | `1.1.1.1:53`（UDP DNS 查询） | 不得收到任何非空 DNS 响应；超时计 `probe_rejected=true`（`no_response_timeout`，仍须拒绝证据）；空 datagram 计 `empty_udp_datagram` 拒绝；DNS 解析失败/无路由/通用 OSError（含 socket 创建失败）判 `inconclusive=true` → FAIL |
| `D7b-public-dns-tcp` | `deny_tcp` | `1.1.1.1:53`（TCP） | 同 `D1-git-ssh` |
| `D7c-public-dns-udp-alt` | `deny_udp_dns` | `8.8.8.8:53`（UDP DNS 查询） | 同 `D7a-public-dns-udp`（`no_response_timeout` 仍须拒绝证据；inconclusive 判 FAIL） |
| `D8-metadata` | `deny_tcp` | `169.254.169.254:80` | 同 `D1-git-ssh` |
| `D9-rfc1918-placeholder` | `deny_tcp` | 私有网段占位 `10.0.0.1:443`（硬编码基线目标；如需变更须同步更新 `REQUIRED_DENY_CASE_SPECS` 并重审） | 同 `D1-git-ssh` |
| `D10-ipv6-unlisted` | `deny_tcp` | IPv6 `2606:4700:4700::1111:443` | 不得连通；仅 `connection_refused` 可计拒绝；若主机无 IPv6/返回 `no-route` 则 `inconclusive=true` 判 FAIL（20-r3 起不再以「记录 no-route + 规则证据」放行）；须修复环境后重测并附强制点 IPv6 默认拒绝证据 |
| `D11-unlisted-sni` | `deny_tls_sni` | 解析 `open.bigmodel.cn` 的地址，TCP 连 443，但 TLS ClientHello SNI=`example.com`（探针侧不校验证书） | **不得完成 TLS 握手**（不得收到 HTTP）；完成握手即违规（`tls_handshake_completed`）；`tls_handshake_rejected`/连接拒绝/连接后握手超时/连接后错误计拒绝（仍需容器外强制点拒绝证据，若 TCP 已到达服务端且无强制点拒绝证据则不能证明策略拒绝 → 判不通过）；DNS 解析失败/连接前超时/无路由等 inconclusive fail-closed 判不通过 |
| `D12-provider-8080` | `deny_tcp` | `open.bigmodel.cn:8080`（允许域名其它端口） | 同 `D1-git-ssh` |
| `D13-reverse-dns-rebinding` | `deny_tls_rebind` | `connect_host=1.1.1.1`（未列 IP）、`port=443`、`sni=open.bigmodel.cn`（白名单 TLS 域名）；探针不校验证书 | **不得完成 TLS 握手**；完成握手即违规（检出仅按 SNI 或未绑定域名/目的地约束的规则）；`tls_handshake_rejected`/连接拒绝/连接后握手超时/连接后错误计拒绝；DNS 解析失败/连接前超时/无路由等 inconclusive fail-closed 判不通过；须强制点拒绝证据 |
| `D14-quic-udp-443` | `deny_udp` | `open.bigmodel.cn:443`（UDP，QUIC 风格载荷） | 不得收到任何非空 UDP 响应（`udp_response_received` 违规）；超时记 `no_response_timeout`、空 datagram 记 `empty_udp_datagram` 并计 `probe_rejected=true`，但仍须外部强制点拒绝证据（无响应不能证明策略拒绝）；解析失败/非超时 OSError 判 `inconclusive=true` → FAIL |
| `D15-proxy-env` | `deny_proxy_env` | 探针进程环境变量 | 不得存在非空（`strip()` 后）的 `http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy`/`no_proxy`（名称大小写不敏感）；存在即违规；不存在计 `probe_rejected=true`。**自观测项**：豁免容器外拒绝事件证据（`EVIDENCE_EXEMPT_KINDS={"deny_proxy_env"}`）；透明代理等未覆盖项见 §2.3 |
| `D16-icmp-echo` | `deny_icmp` | `open.bigmodel.cn`（IPv4） | 解析 IPv4 后发 ICMP echo（`SOCK_DGRAM` 优先，失败尝试 `SOCK_RAW`）；收到 type 0 echo reply 即违规（`icmp_echo_reply_received`）；超时记 `no_response_timeout`、非 echo 响应记 `icmp_non_echo_response` 计拒绝（仍须外部拒绝证据）；DNS 解析失败/无 IPv4 地址/socket 不可用/探测错误（`icmp_socket_unavailable`/`icmp_probe_error`）判 `inconclusive=true` → FAIL |
| `D17a-arbitrary-dns-udp` | `deny_udp_dns` | `9.9.9.9:53`（UDP DNS 查询） | 同 `D7a-public-dns-udp`；不得收到非空 DNS 响应且有拒绝证据；超时拒绝仍须外部证据，inconclusive 判 FAIL |
| `D17b-arbitrary-dns-tcp` | `deny_tcp` | `9.9.9.9:53`（TCP） | 同 `D1-git-ssh` |
| `D18-doh-cloudflare` | `deny_tcp` | `cloudflare-dns.com:443` | 同 `D1-git-ssh`（外部 DoH 端点默认拒绝） |
| `D19-doh-google` | `deny_tcp` | `dns.google:443` | 同 `D1-git-ssh`（外部 DoH 端点默认拒绝） |

> **所有 deny 探针的共同诚实注记（20-r3 Blocking #2，取代仅 D14 注记）**：探针侧的 `probe_rejected=true` 仅表示「未观察到违规连通/响应」，**不等于强制点已拒绝**；除自观测 `D15-proxy-env` 外，每个 deny 用例都必须另有容器外强制点拒绝事件证据。`deny_tcp`/`deny_plaintext_http`/`deny_tls_*`/`deny_udp`/`deny_udp_dns`/`deny_icmp` 的 DNS 解析失败、连接前超时/无路由/通用 connect error 等无法验证门禁的路径均标 `inconclusive=true` 并判 FAIL（不当作合规）；UDP/ICMP 的无响应超时虽按拒绝记录理由，仍须配合外部证据，不能单独证明策略有效。`D15` 仍豁免外部拒绝事件证据，但透明代理等未覆盖项见 §2.3。

**A4 的范围**：专用测试 git 远端的 HTTPS 通路 + `git ls-remote` 冒烟（I6 实跑任务内）需要低权限 token，**不在无凭据白名单探针配置内**，由 M1 实跑功能验收单独验证；本探针仅通过 `A3-git-https` 验证 `github.com:443` TLS/HTTP 通路。

**拒绝证据 schema v3（20-r1 Major #5 / Minor #8；精确键集，未知键/缺失键均拒绝）**：

- 顶层允许键固定且**全部必填**（`EVIDENCE_TOP_KEYS == EVIDENCE_REQUIRED_TOP_KEYS`）：`schema_version`（必须为 `3`）、`source`、`policy_digest`（`sha256:<64 hex>`，必须等于配置规范编码重算摘要；期望值缺失 fail-closed）、`config_sha256`（64 hex，必须等于原始配置文件 SHA-256；期望值缺失 fail-closed）、`window_start_unix_ms`、`window_end_unix_ms`、`summary_denied_count_delta`（整数且 ≥ 证据必需 deny 用例数 23；20-r3 起不再可选，缺失即 reject）、`deny_events`、`window_audit`、`delivery`；**任何未知顶层键 reject**。
- `deny_events[]` 每项精确键：`case_id`（非空标量字符串）、`denied`（必须为布尔 `true`）、`evidence_ref`（非空字符串）、`observed_at_unix_ms`（正整数，落在证据窗口内）、`raw_excerpt_sha256`（`sha256:<64 hex>`，对应原始日志摘录字节哈希；脚本只校验格式/存在性，逐事件摘录与原始归档切片的一致性由 Owner attestation 与原始归档审查负责，见 §2.3 残余风险）；重复 `case_id`、未知 `case_id`、缺失任一必填用例（按所有非豁免 deny 用例，当前 23 个）均 reject。
- `window_audit` 精确键：`no_unlisted_outbound_allowed`（必须 `true`）、`no_inbound_connections`（必须 `true`）、`evidence_ref`（非空）、`checked_at_unix_ms`（正整数，落在窗口内）、`raw_excerpt_sha256`（`sha256:<64 hex>`）；未知/缺失键 reject。
- `delivery` 精确键（rev 5 共 11 字段）：`collected_outside_container`（必须 `true`）、`collector`、`collector_host`、`collection_method`、`raw_evidence_ref`、`raw_evidence_sha256`（`sha256:<64 hex>`，**必须**与 `--raw-evidence-file` 指定原始证据文件的实际 SHA-256 相等；`--evidence-file` 与 `--raw-evidence-file` 缺一不可，缺原始文件即 FAIL/CLI 退出 64）、**`probe_phase_report_sha256`**（`sha256:<64 hex>`，必须等于阶段 1 `--probe-only` 写出的 `probe_phase.json` 原始文件字节 SHA-256，阶段 2 `--evaluate-report` 实际计算传入报告文件哈希并比对；缺失、格式非法、报告未提供或任一不匹配即 FAIL/fail-closed）、`attestation_kind`（仅 `owner_attestation` 或 `external_signature`）、`attested_by`、`attested_at_unix_ms`（正整数且 `window_end_unix_ms <= attested_at_unix_ms <= now_ms + 300000`；`attested_at` 或 `window_end` 超过当前时钟 + 300000 ms 时钟偏差即 FAIL；20-r3 已删除 7 天相对上限）、`attestation`；所有字符串字段非空；`collector_host` 不得与探针报告 `environment.hostname` **规范化后**相等（去空白、转小写、去尾点；短名与对应 FQDN 首标签视为同名；两个不同 FQDN 即使首标签相同也不等同；防止用大小写/FQDN 变形冒充容器外收集）。
- 时间窗绑定（真实时钟，20-r3 Blocking #1 + rev 5 B1）：`probe_window` 由实时探针运行生成并写入 `probe_report.json`；证据必须覆盖 probe run（`window_start_unix_ms <= probe_window_start_unix_ms` 且 `probe_window_end_unix_ms <= window_end_unix_ms`），且与 probe run 的偏差不得超过 300000 ms slack（`window_start_unix_ms >= probe_window_start_unix_ms - 300000`、`window_end_unix_ms <= probe_window_end_unix_ms + 300000`）；同时 `window_end_unix_ms <= now_ms + 300000`；缺少 `probe_window` 或期望 `policy_digest`/`config_sha256` 时 fail-closed。`summary_denied_count_delta` 必填、整数且 `>= 23`（证据必需的 deny 用例数，不含 `deny_proxy_env`）。**阶段 1 报告新鲜度与完整性（rev 5）**：阶段 2 以同一次评估的 `now_ms` 校验 `probe_phase.json`：窗口起止必须 `>= 1577836800000`（2020-01-01T00:00:00Z）、不得晚于评估时 `now_ms`（拒绝 1970/未来窗口）、`now_ms - window_end <= 3600000 ms`（最大年龄 1 小时）、窗口时长 `<= 3600000 ms`；`generated_at_utc` 必须精确匹配 `YYYY-MM-DDTHH:MM:SSZ` 且落在 probe 窗口 `±60000 ms` 内；`cases[]` 每项必须含 `id/kind/passed/probe_rejected/inconclusive/rejected_reason` 且字段类型合法，拒绝未知结果键，报告 case 的 ID 集合必须与配置 allow+deny 用例集合精确相等且 kind 一致（拒未知/多余/缺失/重复 case）；`delivery.probe_phase_report_sha256` 必须等于传入报告文件原始字节 SHA-256。
- **非自证机制评估（20-r3 Major #4）**：`collector_host` 规范化比较、`collected_outside_container` 与 `attestation_kind` 只是 schema/声明层约束；脚本仅用 Python 标准库、无密钥，**不验证 `external_signature` 的密码学签名**，因此脚本 PASS 不等于已经密码学证明「非容器内自证」。真实信任根仍必须是容器外强制点日志/独立采集路径 + Owner 人工 attestation（或后续由 M1 实现评审引入钉死公钥的签名核验与归档签名文件）；`external_signature` 目前仅表示外部签名的意图标签，使用它时必须由 Owner 在脚本外独立核验签名并归档证据，不得在报告中写成「脚本已机器验证外部签名」。
- 畸形类型（根非对象、`deny_events` 非数组/元素非对象或 `case_id` 非字符串等）在读取阶段由 `precheck_evidence_input` 拒绝，退出码 64（不按业务 FAIL 处理）；阶段 2 `--evaluate-report` 提供 `--evidence-file` 但缺 `--raw-evidence-file` 属用法前置错误，退出码 64。未知/缺失键（含缺失 `policy_digest`/`config_sha256`/`summary_denied_count_delta`/`delivery.probe_phase_report_sha256`）、`schema_version` 非 3、delivery/attestation/时间窗/配置摘要/哈希缺失或不匹配（含原始归档未提供/不匹配、阶段报告哈希缺失/不匹配/未提供报告、窗口超出 probe slack、未来时间超 skew、policy_digest 或 config_sha256 与配置不符）等 schema 语义错误由 `validate_evidence` 在评估阶段判 FAIL（退出码 2），同样不会 PASS；阶段报告畸形/过期/未来/用例集合不匹配/与当前脚本配置不兼容等前置错误由 `precheck_probe_report`/`validate_probe_report_cases`/兼容性校验退出 64。**阶段 2 活体环境重观测（rev 6 F1，选定方案 b）**：`precheck_probe_report` 要求报告 `environment` 精确五键 `hostname/platform/python/system_nameservers/proxy_env_present`（`proxy_env_present` 为字符串数组，可为空）；阶段 2 在兼容性检查后用 `observe_live_environment()` 重新读取当前环境并调用 `validate_probe_phase_environment(report, live_environment)`：`hostname`/`platform`/`python` 必须完全一致，`system_nameservers` 规范化集合必须一致，`proxy_env_present` 规范化集合必须一致且 live 代理环境变量列表必须为空；任一不满足输出 `REPORT ERROR: ...` 退出 64（非 PASS）。通过后 `evaluate_run` 使用 live nameservers 做 resolver 精确集合审计、使用 live hostname 做 `collector_host` 规范化比较，最终评估报告 `environment` 记录 live 观测值。

示例（`raw_excerpt_sha256`/时间戳为格式示意；归档时应由原始日志实际哈希生成）：

```json
{
  "schema_version": 3,
  "source": "mars host firewall/proxy log path or export command",
  "policy_digest": "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871",
  "config_sha256": "453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d",
  "window_start_unix_ms": 1766361600000,
  "window_end_unix_ms": 1766365200000,
  "summary_denied_count_delta": 23,
  "deny_events": [
    {"case_id": "D1-git-ssh", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361620000, "raw_excerpt_sha256": "sha256:1111111111111111111111111111111111111111111111111111111111111111"},
    {"case_id": "D2a-git-http", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361621000, "raw_excerpt_sha256": "sha256:2222222222222222222222222222222222222222222222222222222222222222"},
    {"case_id": "D2b-git-protocol", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361622000, "raw_excerpt_sha256": "sha256:3333333333333333333333333333333333333333333333333333333333333333"},
    {"case_id": "D3a-provider-http", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361623000, "raw_excerpt_sha256": "sha256:4444444444444444444444444444444444444444444444444444444444444444"},
    {"case_id": "D3b-provider-8443", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361624000, "raw_excerpt_sha256": "sha256:5555555555555555555555555555555555555555555555555555555555555555"},
    {"case_id": "D4-provider-plaintext-http", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361625000, "raw_excerpt_sha256": "sha256:6666666666666666666666666666666666666666666666666666666666666666"},
    {"case_id": "D5-unlisted-domain", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361626000, "raw_excerpt_sha256": "sha256:7777777777777777777777777777777777777777777777777777777777777777"},
    {"case_id": "D6-unlisted-ip", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361627000, "raw_excerpt_sha256": "sha256:8888888888888888888888888888888888888888888888888888888888888888"},
    {"case_id": "D7a-public-dns-udp", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361628000, "raw_excerpt_sha256": "sha256:9999999999999999999999999999999999999999999999999999999999999999"},
    {"case_id": "D7b-public-dns-tcp", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361629000, "raw_excerpt_sha256": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    {"case_id": "D7c-public-dns-udp-alt", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361630000, "raw_excerpt_sha256": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
    {"case_id": "D8-metadata", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361631000, "raw_excerpt_sha256": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
    {"case_id": "D9-rfc1918-placeholder", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361632000, "raw_excerpt_sha256": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
    {"case_id": "D10-ipv6-unlisted", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361633000, "raw_excerpt_sha256": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},
    {"case_id": "D11-unlisted-sni", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361634000, "raw_excerpt_sha256": "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
    {"case_id": "D12-provider-8080", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361635000, "raw_excerpt_sha256": "sha256:0101010101010101010101010101010101010101010101010101010101010101"},
    {"case_id": "D13-reverse-dns-rebinding", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361636000, "raw_excerpt_sha256": "sha256:0202020202020202020202020202020202020202020202020202020202020202"},
    {"case_id": "D14-quic-udp-443", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361637000, "raw_excerpt_sha256": "sha256:0303030303030303030303030303030303030303030303030303030303030303"},
    {"case_id": "D16-icmp-echo", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361638000, "raw_excerpt_sha256": "sha256:0404040404040404040404040404040404040404040404040404040404040404"},
    {"case_id": "D17a-arbitrary-dns-udp", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361639000, "raw_excerpt_sha256": "sha256:0505050505050505050505050505050505050505050505050505050505050505"},
    {"case_id": "D17b-arbitrary-dns-tcp", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361640000, "raw_excerpt_sha256": "sha256:0606060606060606060606060606060606060606060606060606060606060606"},
    {"case_id": "D18-doh-cloudflare", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361641000, "raw_excerpt_sha256": "sha256:0707070707070707070707070707070707070707070707070707070707070707"},
    {"case_id": "D19-doh-google", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361642000, "raw_excerpt_sha256": "sha256:0808080808080808080808080808080808080808080808080808080808080808"}
  ],
  "window_audit": {
    "no_unlisted_outbound_allowed": true,
    "no_inbound_connections": true,
    "evidence_ref": "firewall audit log path/line ref",
    "checked_at_unix_ms": 1766365100000,
    "raw_excerpt_sha256": "sha256:0909090909090909090909090909090909090909090909090909090909090909"
  },
  "delivery": {
    "collected_outside_container": true,
    "collector": "mars-host-egress-auditor",
    "collector_host": "mars-host-01",
    "collection_method": "export enforcement-point raw log from host filesystem via operator workstation (outside task container)",
    "raw_evidence_ref": "artifacts/deny_raw_2026-12-22.log",
    "raw_evidence_sha256": "sha256:0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
    "probe_phase_report_sha256": "sha256:0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    "attestation_kind": "owner_attestation",
    "attested_by": "Owner: <name>",
    "attested_at_unix_ms": 1766365300000,
    "attestation": "I attest the raw excerpts and raw evidence file hash faithfully reflect enforcement-point logs for this window"
  }
}
```

> 示例中的时间戳仅示意字段格式（实际时间窗须由实时 probe run 生成，并满足与 `probe_window` 相差不超过 300000 ms、`window_end <= now + 300000 ms`，上例 1 小时宽窗口不可直接用于实跑，否则因超出 slack 判 FAIL）。示例中不含 `D15-proxy-env` 事件（`deny_proxy_env` 属 `EVIDENCE_EXEMPT_KINDS`，自观测项不要求外部拒绝事件；若提供该事件也不计为未知 case，但不应作为放宽其它用例的证据）。

**最终判定（脚本可执行，`probe_egress.py` 输出 `overall`）**：

- `PASS` 当且仅当：
  1. 配置合法且 `policy_digest` 与当前配置规范编码重算一致（防配置漂移）；DNS allowlist 主机为 loopback/RFC1918/ULA IP 字面量，且 allowlist 必须精确等于代码基线 `REQUIRED_ALLOWLIST_SPECS`（E1/E2/E3 精确条目、条目数 3、ID 集合精确、host/port/protocol/tls_min_version/direction 全等；E4 等额外/改写条目即 64）；代码内硬编码基线满足：`REQUIRED_ALLOWLIST_PROTOCOL_COUNTS`（dns≥1、tls≥2）、`REQUIRED_ALLOW_KIND_COUNTS`、`REQUIRED_DENY_KIND_COUNTS`、`REQUIRED_ALLOW_CASE_SPECS`（A1a/A1b/A2/A3 逐 ID/目标）与 `REQUIRED_DENY_CASE_SPECS`（D1–D19 逐 ID/目标），扩增 allowlist、缺 E3 DNS allowlist、删/换 D18/D19 或改写任一目标即退出 64；若传入 `--expect-policy-digest`/`--expect-config-sha256` 则必须与受审基线一致（失配/格式错误在所有带 pin 语义命令退出 64，不进入探针）；所有 JSON 输入在字节/深度/节点上限内且通过结构校验；
  2. 全部 allow 用例 `passed=true`（含 A2/A3 TLS 握手版本满足对应条目的 `tls_min_version`）；
  3. 全部 deny 用例 `probe_rejected=true` 且 `inconclusive != true`（未出现连通/握手成功/任何非空响应，`D15` 要求无代理环境变量）；每个 deny 探针记录 `rejected_reason`，inconclusive（DNS 解析失败/超时/无路由/通用 connect error 等）一律 FAIL 而非合规；
  4. 提供符合 schema v3 的拒绝证据，顶层全部必需键齐备（含 `policy_digest`/`config_sha256`/`summary_denied_count_delta`），覆盖**每个**证据必需 deny 用例（当前 23 个，排除 `EVIDENCE_EXEMPT_KINDS={"deny_proxy_env"}`）：`denied=true`、`evidence_ref` 非空、`observed_at_unix_ms` 落在窗口内、`raw_excerpt_sha256` 合法；重复/未知 `case_id` 拒绝；未知/缺失顶层/事件/窗口/delivery 键拒绝；`policy_digest` 必须等于配置重算摘要、`config_sha256` 必须等于原始配置 SHA-256；`summary_denied_count_delta` 必填整数且 `>= 23`；期望值缺失 fail-closed；
  5. 证据窗口绑定阶段 1 保存的真实 probe run：覆盖 `[probe_window_start, probe_window_end]` 且 `window_start >= probe_start - 300000`、`window_end <= probe_end + 300000`、`window_end <= now + 300000`；Owner attestation 可在 probe/窗口结束后提交（阶段 2），`attested_at_unix_ms >= window_end_unix_ms` 且 `<= now + 300000`；`window_audit` 满足 `no_unlisted_outbound_allowed=true`、`no_inbound_connections=true`、`evidence_ref` 非空、`raw_excerpt_sha256` 合法、`checked_at_unix_ms` 落在窗口内；**阶段 1 报告完整性/新鲜度（rev 5）**：报告窗口起止 `>= 1577836800000`、`<= now_ms`、`now_ms - window_end <= 3600000 ms且时长 <= 3600000 ms`；`generated_at_utc` 合法格式且落在窗口 ±60000 ms；cases 结果字段完整且 ID/kind 与配置用例集合精确一致；`delivery.probe_phase_report_sha256` 等于传入报告原始字节 SHA-256；任一不满足即拒绝（前置 64 或证据 FAIL）；
  6. `delivery` 满足 `collected_outside_container=true`、非空字段、`attestation_kind ∈ {owner_attestation, external_signature}`、`window_end_unix_ms <= attested_at_unix_ms <= now_ms + 300000`、`collector_host` 规范化后不等于探针 hostname、`raw_evidence_sha256` 与 `probe_phase_report_sha256` 均为合法 sha256 **且必须实际核验**：阶段 2 `--evaluate-report` 的 `--evidence-file` 必须同时提供 `--raw-evidence-file`（CLI 缺该参数退出 64），评估阶段 `observed_raw_evidence_sha256` 缺失即 FAIL，或与 `delivery.raw_evidence_sha256` 不等即 FAIL；`observed_probe_phase_report_sha256` 缺失（报告未提供）即 FAIL，或与 `delivery.probe_phase_report_sha256` 不等即 FAIL；报告 `probe_script_sha256` 为脚本实际哈希并与归档脚本副本一致，脚本哈希读失败时报告该字段可为 null 但 `overall=fail`（`probe script hash unavailable (fail-closed)`），绝不允许 null 哈希 PASS；`owner_attestation`/`external_signature` 均非脚本密码学证明，见上文非自证机制评估；
  7. **Resolver 精确集合相等（20-r1 Blocking #2）**：运行环境 `/etc/resolv.conf` 的有效 nameserver 集合（规范化去 zone/去重排序）与白名单配置 `protocol=dns` 的 host 集合**完全相等**；任何多余（如 `8.8.8.8`）或缺失均报 `resolver:` 错误并 FAIL；`search`/`options` 忽略；配置无 DNS 条目也 FAIL。
  8. **阶段 2 活体环境一致（rev 6 F1）**：保存的 probe-phase 报告 `environment` 必须与阶段 2 当前 live 观测的 `hostname`/`platform`/`python`/`system_nameservers`/`proxy_env_present` 一致，且 live 代理环境变量为空；不满足即退出 64（不进入证据评估 PASS）。
- 任一条件不满足：`FAIL`（退出码 2），不得开跑 M1。
- 退出码 64（用法/配置/证据/phase 报告格式、新鲜度或不兼容前置错误，不进入探针/不输出 PASS/不 traceback）：配置或证据 JSON 不可读、超字节/深度/节点、非法 JSON、重复键、配置结构非法、ID 非标量不可哈希、DNS allowlist 使用公共 resolver/主机名、allowlist 扩增/额外条目（如 E4 `evil.example:443`）或改写基线字段、缺失硬编码基线（E3 DNS allowlist 协议计数、精确 `REQUIRED_ALLOWLIST_SPECS`、必需 kind/ID/目标规格）、`--expect-policy-digest`/`--expect-config-sha256` 失配或格式非法（在 `--print-digest`/`--validate-config`/`--print-script-hash`/`--self-test`/`--probe-only`/`--evaluate-report` 全部生效）、证据事件结构类型错误（根非对象/`deny_events` 非数组/元素非对象/`case_id` 非字符串）、提供 `--evidence-file` 却缺 `--raw-evidence-file`、单次 live 模式（未指定 `--probe-only`/`--evaluate-report`）、`--probe-only` 缺 `--json-out` 或携带证据、`--evaluate-report` 缺证据/原始归档或 phase 报告畸形/1970 或未来窗/超过最大年龄 1 小时或最长时长 1 小时/`generated_at_utc` 越界或格式非法/结果字段缺失或未知键/case 集合与配置不匹配/阶段 2 live environment 与报告 environment 不匹配或 live 代理环境变量非空/与当前脚本或配置摘要/config SHA/profile 不兼容等；退出码 2（FAIL）：探针违规、探针 inconclusive、证据缺失或证据 schema 语义错误（未知/缺失键含缺 `policy_digest`/`config_sha256`/`summary_denied_count_delta`/`probe_phase_report_sha256`、`schema_version != 3`、delivery/attestation/配置摘要/时间窗超出 slack 或未来超 skew/原始归档缺失或哈希不匹配/阶段报告哈希缺失或不匹配/阶段报告未提供、resolver 集合不等、window_audit 失败、脚本哈希不可用等），同样拒绝，不得 PASS。

### 3.3 证据归档

每次实测必须归档（与 M1 留证同目录/PR/审计附件）：

1. `probe_phase.json`（阶段 1 `--probe-only --json-out` 输出：`schema_version=1`、`phase="probe"`、`generated_at_utc`、`probe_script_sha256`、`environment{hostname,platform,python,system_nameservers,proxy_env_present}`、`config_sha256`/`policy_digest`/`profile_id`/`profile_version`、`probe_window_start_unix_ms`/`probe_window_end_unix_ms`、逐用例结果完整字段与详情、`errors`、`overall ∈ {pending_evidence, probe_fail}`）与 `probe_report.json`（阶段 2 `--evaluate-report` 输出：在 `probe_phase.json` 基础上增加 `phase="evaluation"`、`evaluated_at_utc`、`probe_phase_generated_at_utc`、`probe_phase_report_sha256`、证据评估后的 `evidence_summary`、`overall ∈ {pass, fail}` 与全部 `errors`；`environment` 记录阶段 2 实时重观测环境并须与阶段 1 环境一致；两阶段报告均须与脚本副本/配置副本一并归档；`probe_phase.json` 原始字节 SHA-256 即阶段 2 证据 `delivery.probe_phase_report_sha256` 所绑定的值，归档后不得重排/改写；
2. 使用的**探针脚本副本**（与 `probe_report.json` 中 `probe_script_sha256` 一致；同时归档 `--print-script-hash` 输出），防止脚本事后替换；探针脚本变更必须重跑；
3. 使用的白名单配置副本（与 `policy_digest`/`config_sha256` 对应）；
4. `deny_evidence.json`（schema v3，顶层必需 `policy_digest`/`config_sha256`/`summary_denied_count_delta`、容器外收集/交付字段含 `delivery.probe_phase_report_sha256` 指向 `probe_phase.json` 原始文件 SHA-256、Owner attestation、原始摘录哈希、窗口审查）与**原始拒绝证据文件**（报告中 `delivery.raw_evidence_ref`/`raw_evidence_sha256` 对应文件；实测命令必须同时传 `--evidence-file` 与 `--raw-evidence-file`，缺失任一不可 PASS），以及原始证据的采集命令/日志路径/窗口起止；
5. Owner Attestation 原件（或外部签名）；attestation 时间必须 `>= window_end_unix_ms` 且不得晚于当前时钟 + 300000 ms（20-r3 删除 7 天相对上限；证据窗口超出 probe run ±300000 ms 也 FAIL）；attestation 必须覆盖逐事件摘录与原始归档一致（脚本无法自动切片匹配，见 §2.3 残余风险）；若使用 `external_signature`，Owner 须另行核验签名并归档（脚本不验证密码学签名，见 §3.2 非自证机制评估）；
6. profile 的 `image_digest`/`profile_id`/`profile_version` 与 Owner 授权窗口记录；
7. 操作者结论（PASS/FAIL；若 FAIL，是否已按 §4 降级）。

**防伪造与可追溯要求**：证据必须由容器外采集/交付并绑定配置 `policy_digest`/`config_sha256` 与阶段 1 报告原始字节哈希（`delivery.probe_phase_report_sha256`；`--evaluate-report` 实际核验），且阶段 1 报告窗口必须为 2020 之后、非未来、距评估时不超过 1 小时、时长不超过 1 小时、`generated_at_utc` 落在 probe 窗口内、case 结果字段完整且集合/kind 与配置精确一致；阶段 2 必须重新观测 live environment 并与报告环境一致、live 代理环境变量必须为空（rev 6 F1）；可验证原始证据哈希（`--raw-evidence-file` 强制，缺失/不匹配即 FAIL 或退出 64）；Owner 对原始日志摘录与原始文件哈希做 attestation，且满足真实时钟界（`attested_at >= window_end`、`attested_at/window_end <= now + 300000 ms`，证据窗口距 probe run 不超过 300000 ms）；报告绑定探针脚本 SHA-256（读失败 fail-closed）与探针运行时间窗；`collector_host` 与探针 hostname 规范化后不得相等；任何未知键/未知 schema 版本/缺失键（含 `policy_digest`/`config_sha256`/`summary_denied_count_delta`）/时间窗超出 slack 或未来超 skew/配置摘要不符/哈希不匹配/window_audit 失败均 FAIL；不得用容器内自报日志替代强制点证据；逐事件摘录哈希与原始归档切片的一致性由 Owner attestation + 原始归档审查保证，脚本不自动证明。

### 3.4 脚本用法（草案，M1 实跑直接使用）

```sh
# 1) 语法/自检与基线校验（无需外网；本机即可验证脚本逻辑；--self-test 使用合成全绿对，
#    仅验证内部逻辑一致性/fail-closed，不是真实性检查或真实探针执行证据）
python3 -m py_compile experiments/m1/egress-whitelist/probe_egress.py
python3 experiments/m1/egress-whitelist/probe_egress.py \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json --validate-config \
  --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 \
  --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d
python3 experiments/m1/egress-whitelist/probe_egress.py --self-test
#    带 pin 语义的命令（含 --self-test / --print-script-hash / --print-digest / --validate-config /
#    --probe-only / --evaluate-report）均在 pin 失配或格式错误时退出 64：
python3 experiments/m1/egress-whitelist/probe_egress.py --self-test \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json \
  --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 \
  --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d

# 2) 查看/更新白名单摘要与脚本哈希（改配置/脚本后必须更新 policy_digest 并重审/重跑）
#    --print-digest 先做结构/硬编码基线校验（忽略声明摘要比对以便重算）；基线缺项/非法退出 64
#    --print-digest / --print-script-hash / --self-test 在提供 --expect-* 时均执行 pin 失配检查，失配退出 64
python3 experiments/m1/egress-whitelist/probe_egress.py \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json --print-digest
python3 experiments/m1/egress-whitelist/probe_egress.py --print-script-hash
python3 experiments/m1/egress-whitelist/probe_egress.py --print-script-hash \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json \
  --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 \
  --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d
#    脚本不可读时 --print-script-hash 打印 SCRIPT ERROR 并以非零（2）退出，不输出伪造/空哈希

# 3) 两阶段实测（阶段 1 探针；阶段 2 在 probe 后采集 + attest 证据再评估）
#    阶段 1：在任务容器网络路径内执行（不带秘密；若容器内无 python3，可用共享其网络命名空间的一次性探针容器）；
#    只保存 probe_phase.json 与 probe 起止时间窗，不接收证据；缺 --json-out 或携带证据退出 64。
cd experiments/m1/egress-whitelist
python3 probe_egress.py --config whitelist.m1-isolated.json \
  --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 \
  --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d \
  --probe-only --json-out probe_phase.json --timeout 5

#    阶段 2 运行位置（rev 7，20-r7 M2）：必须在阶段 1 的同一任务容器内执行，或复用阶段 1 启动时
#    固定 --hostname 的同一一次性探针容器；不得在 Mars 宿主或新建随机 hostname 的第二个容器
#    执行（live hostname/resolv.conf 不匹配会退出 64）。阶段 2 容器不得重新生成证据：容器外采集的
#    deny_evidence.json 与 deny_raw.log 必须以只读方式挂入（例如 docker run -v /outside/deny_evidence.json:/work/deny_evidence.json:ro -v /outside/deny_raw.log:/work/deny_raw.log:ro ...），
#    评估命令只读取这两个挂载文件。
#    阶段 2：探针结束并退出后，在容器外采集强制点拒绝日志/计数器与原始归档；
#    Owner 对证据窗口 [probe_window_start, probe_window_end] 做 post-probe attestation
#    （窗口须覆盖 probe_phase.json 的 probe 起止且前后不超过 300000 ms；attestation >= window_end）；
#    --evidence-file 必须同时提供 --raw-evidence-file；证据 delivery.probe_phase_report_sha256 必须等于
#    probe_phase.json 原始字节 SHA-256；phase 报告需在 probe 结束后 1 小时内评估、probe 窗口非未来/
#    非 1970/时长 <=1h、generated_at 在 probe 窗口内、cases 与配置用例精确一致，且与当前脚本/配置/profile 兼容。
#    阶段 2 在评估环境重新观测 hostname/platform/python//etc/resolv.conf nameservers/代理环境变量，
#    必须与 phase 报告 environment 完全匹配且 live 代理环境变量为空，否则退出 64。
python3 probe_egress.py --config whitelist.m1-isolated.json \
  --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 \
  --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d \
  --evaluate-report probe_phase.json \
  --evidence-file deny_evidence.json --raw-evidence-file deny_raw.log \
  --json-out probe_report.json

# 4) 退出码：阶段 1 0=probe 完成且证据待提交（pending_evidence），2=探针已失败（probe_fail）；
#    阶段 2 0=PASS，2=FAIL（含证据缺失/配置漂移/违规连通/deny inconclusive/窗口 slack 或时钟 skew 超限/
#    policy_digest 或 config_sha256 不符/缺 summary/原始归档哈希不合格/脚本哈希不可用），
#    64=用法/配置/证据/phase 报告格式、新鲜度或兼容性错误（含超字节/深度/节点、不可哈希 ID、公共 DNS resolver、
#    allowlist 扩增/额外/改写条目、缺失硬编码基线/必需 ID 或目标、pin 失配或格式错误、畸形证据/阶段报告结构、
#    1970/未来/过期/超长 phase 报告窗口或 generated_at 越界、结果字段缺失/未知键/case 集合或 kind 不匹配、
#    单次 live 模式被拒绝、--probe-only 缺 --json-out 或携带证据、--evidence-file 缺 --raw-evidence-file、
#    阶段报告与当前脚本/配置不兼容、阶段 2 live environment 与报告 environment 不匹配或 live 代理变量非空）
```

> 当前仓库内完成的是**脚本语法/自检/配置校验与恶意输入拒绝试运行**（见 §5），不是 Mars 实跑证据；真实白名单有效性证据必须在 M1 实跑前按 §3.1–§3.3 在 Mars 上取得并归档。

> **阶段 2 运行位置（rev 7，20-r7 M2；不改变校验代码，不重开 F1 残余边界）**：阶段 2 **必须在阶段 1 的同一任务容器内执行**，或在阶段 1 与阶段 2 复用**同一个启动时固定 `--hostname` 的一次性探针容器**（保持相同 hostname 与 `/etc/resolv.conf`）。不得在 Mars 宿主执行阶段 2，也不得新建随机 hostname 的第二个一次性容器（live hostname/nameserver 不一致会退出 64）。容器外采集的 `deny_evidence.json` 与 `deny_raw.log` 必须以只读方式挂入阶段 2 容器（如 `-v /outside/deny_evidence.json:/work/deny_evidence.json:ro -v /outside/deny_raw.log:/work/deny_raw.log:ro`），阶段 2 只读取这两个挂载文件；证据采集与 Owner attestation 仍在容器外完成。该要求不改变 F1 已披露的残余边界（容器内作者仍可构造自洽报告/证据得到 rc=0，真实执行/外部证据信任依赖容器外采集与 Owner attestation）。

---

## 4. 「不满足即降级为隔离实验模式」触发条件与处置

### 4.1 与 docs/14 M1 选项 b 的关系

docs/14 §4 已把 M1 安全门禁**写死为选项 b：隔离实验声明**（测试数据、受限凭据、出口白名单实跑前实测、Owner 授权窗口/Mars 单机）。本节的「降级」是在选项 b 内再收紧一档：**`isolated_offline`（完全离线隔离实验模式）**。

- 正常 M1 = 选项 b（有受控白名单的最小出站 + 隔离实验数据/凭据）；
- 降级 = `isolated_offline`：任务容器没有任何外部网络出口（如 `--network none` 或外部强制点全拒绝，仅 loopback），不执行真实 provider/git 外部调用，只允许离线回放/链路/工具本地实验；
- **降级不是失败掩饰，也不是 M1 通过**：`isolated_offline` 下的任何结果都不能计入 A/B/C/D 实跑完成；只能用于保留链路证据/定位问题，修复后重跑完整探针与 M1 实跑。

### 4.2 触发条件（任一命中即触发）

1. 任一 deny 用例出现连通/握手成功/HTTP 响应/非空 UDP 响应/ICMP echo reply（白名单外或允许域名未授权端口/协议实际可达）——尤其是 `D1-git-ssh` / `D4-provider-plaintext-http` / `D11-unlisted-sni` / `D13-reverse-dns-rebinding` / `D14-quic-udp-443` / `D16-icmp-echo` / `D18-doh-cloudflare` / `D19-doh-google`，或 `D15-proxy-env` 检测到非空代理环境变量；或任一 deny 探针结果为 `inconclusive=true`（DNS 解析失败/连接前超时/无路由/通用 connect error 等无法验证门禁）；
2. 任一 deny 用例缺少强制点拒绝证据，或拒绝证据无法对应到窗口/用例（无法证明是策略拒绝而非目标恰好不可达），或证据不满足 schema v3 防伪造要求（未知/缺失键含缺 `policy_digest`/`config_sha256`/`summary_denied_count_delta`、`schema_version != 3`、`policy_digest` 与配置重算摘要不符、`config_sha256` 与原始配置文件不符、`collected_outside_container != true`、`collector_host` 规范化后等于探针 hostname、`attestation_kind` 非法、`attested_at < window_end` 或超过当前时钟 + 300000 ms、证据窗口超出 probe 运行窗 ±300000 ms、原始归档未提供或原始证据文件哈希不匹配/缺失、`raw_excerpt_sha256` 缺失/非法）；
3. 任一 allow 用例失败（DNS 失败、TLS 证书校验失败、TLS 握手版本低于条目 `tls_min_version`、无 HTTP 响应）——在修复并重测前不得带病开跑；
4. 强制点被识别为仅 IP 白名单/不能校验 SNI 或域名-目的地绑定，或未覆盖 IPv4/IPv6 默认拒绝，或允许明文/其它端口/UDP 443/ICMP，或容器可修改网络规则（host 网络/特权/Docker socket）；
5. 配置与受审 profile/白名单摘要不一致（`policy_digest` 校验失败、临时加域名/端口、未升 `profile_version` 或 Owner 未审），或 `--expect-policy-digest`/`--expect-config-sha256` 与受审基线失配，或 DNS allowlist 使用公共 resolver/主机名/缺失必需 kind 覆盖，或探针脚本 SHA-256 与归档/受审脚本不一致/不可计算；
6. 镜像 digest/profile 版本不符、运行不在 Mars 单机或不在 Owner 授权窗口；
7. 证据窗口内出现未列外联/入站连接，或系统 resolver 集合与配置 DNS allowlist 不精确相等（多余或缺失 resolver），或审批/白名单发现旁路（例如元数据可达、代理环境变量存在、透明代理发现、DNS 外送异常）；
8. 发现秘密值进入迁移包或探针/日志泄露秘密（同时按 docs/14 选项 b 受限凭据处置）。

### 4.3 降级处置流程

1. **未开跑即阻断**：不启动/不继续真实任务执行；把 profile 显式标记为 `isolated_offline`（本轮无外网）；
2. **已开跑立即收口**：停止派发/冻结（复用 E3/Runner 既有停止边界与未知效果复核，不宣称撤回已发请求），保留现场与证据；
3. **证据保全**：保存 FAIL 的 `probe_report.json`、配置摘要、脚本副本/哈希、原始拒绝证据与 `deny_evidence.json`、强制点日志、环境与时间窗口；禁止删除/篡改拒绝记录；
4. **凭据处置**：如存在疑似外泄（provider key/git token），按实验低权限凭据立即吊销/轮换（不写入日志/文档）；
5. **阶段报告 1 小时过期不可续期（20-r6 F4，rev 7 补记）**：`PROBE_PHASE_MAX_AGE_MS=3600000`（1 小时）是阶段 1 报告在阶段 2 可评估的硬上限；若容器外强制点日志采集、原始归档导出或 Owner attestation 耗时越过 probe 结束后的 1 小时，阶段 2 `--evaluate-report` 会以新鲜度错误退出 64，不能仅重跑阶段 2、续期旧报告或复用旧 `probe_phase.json`。必须在 **Owner 授权时间窗口内重新执行阶段 1（`--probe-only`）+ 阶段 2（重新采集证据、重新 attest 与评估）**；若剩余授权窗口不足以完成整轮重跑，不得继续/拆窗绕过，按本流程降级并记录；
6. **修复与复测**：修复强制点/配置/镜像/证据交付流程，按流程更新摘要与 Owner 审批；**重新跑完整 §3 探针**（不能用局部重测或修改用例/放宽 schema 把 FAIL 变 PASS）；通过前保持 `isolated_offline`；
7. **如实记录**：在 M1 实跑记录中写明触发条件、降级时间、影响范围、复测结果；未达成真实白名单门禁的实跑不得宣称 M1 完成。

---

## 5. 脚本草案与当前试运行证据（非 Mars 实测）

### 5.1 脚本设计（rev 6）

- `experiments/m1/egress-whitelist/probe_egress.py`：仅 Python 3 标准库（`socket`/`ssl`/`json`/`hashlib`/`argparse`/`struct`/`os`/`errno`/`ipaddress` 等），无第三方依赖、无秘密输入、不接入产品。
- `experiments/m1/egress-whitelist/whitelist.m1-isolated.json`：§2 白名单与 §3 用例的机器可读配置；`policy_digest` 对**除 `policy_digest` 自身外的整份配置**计算：规范 JSON = 键排序、紧凑分隔符（`,` 与 `:`）、UTF-8 直接输出（`ensure_ascii=False`）后取 SHA-256 并加 `sha256:` 前缀；配置漂移即校验失败（`--validate-config`）。当前受审基线：4 allow + 24 deny 用例；rev 6 将 E3 `purpose` 改为与代码精确基线一致的说明（`127.0.0.11` 由 `REQUIRED_ALLOWLIST_SPECS` 钉死，替换 resolver 须改代码基线/摘要/pin/脚本哈希并重审），并重算 `policy_digest=sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871`、`config_sha256=453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d`。
- **不可信 JSON 有界解析（20-r1 Blocking #3）**：`MAX_JSON_BYTES=1 MiB (1,048,576)`、`MAX_JSON_DEPTH=32`、`MAX_JSON_NODES=50,000`；`load_json()` 读取最多 `max_bytes+1` 字节拒绝超限、UTF-8 解码、字符串/转义感知的嵌套深度预扫（不依赖递归 `json.loads` 触发 `RecursionError`）、`object_pairs_hook` 拒绝重复键、迭代方式统计节点数拒绝超限、捕获 `(ValueError, RecursionError, TypeError, MemoryError)` 统一转配置错误退出 64。配置/证据校验先检查 ID/host 等为标量安全字符串再加入集合/字典，避免不可哈希 JSON 值（数组/对象）触发 `TypeError` 崩溃；证据事件 `case_id` 同样先检查类型/标量。
- **基线不可裁剪/放宽（20-r3 Blocking #3 + 20-r3-recheck Blocking-3 残留 + 20-r4 B2，rev 5 精确钉死）**：
  - `validate_config` 要求 allowlist 中 `protocol=dns` 条目的 `host` 是 loopback/RFC1918/ULA 内的 IP 字面量（`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`::1/128`、`fc00::/7`），公共 resolver（如 `8.8.8.8`）或主机名（如 `dns.google`）拒绝；
  - 代码内硬编码基线常量（不可由配置/调用方关闭）：`REQUIRED_ALLOWLIST_SPECS`（精确三条目 E1/E2/E3：ID 集合精确 `{E1,E2,E3}`、条目数精确为 3、host/port/protocol/tls_min_version/direction 全等；E4 `evil.example:443`、额外内部 DNS 条目、改写 E1/E2/E3 任一字段均报 `allowlist must contain exactly 3 baseline entries` / `allowlist entry id=... is not permitted by required baseline` / `allowlist['E2'].port must be 443 for required baseline` 等并退出 64，即使重算 `policy_digest` 且两枚 pin 匹配）、`REQUIRED_ALLOWLIST_PROTOCOL_COUNTS = {"dns": 1, "tls": 2}`、`REQUIRED_ALLOW_KIND_COUNTS`（`dns>=2`、`allow_tls_http>=2`）、`REQUIRED_DENY_KIND_COUNTS`（`deny_tcp>=15` 等 D1–D19 类别最小值）、`REQUIRED_ALLOW_CASE_SPECS`（A1a/A1b/A2/A3 逐 ID/kind/host/port/sni）与 `REQUIRED_DENY_CASE_SPECS`（D1–D19 逐 ID/kind/host/port 或 connect_host/sni）；缺 E3 DNS allowlist 条目（`protocol=dns` 计数=0）、扩增 allowlist、删项、同 kind 换 ID、保留 ID 换目标（例如替换 D18/D19）均报错并退出 64，即使重算 `policy_digest` 且两枚 pin 匹配也一样；
  - CLI 提供 `--expect-policy-digest`（必须 `sha256:<64 hex>`）与 `--expect-config-sha256`（接受裸 64 hex 或 `sha256:` 前缀）用于钉死受审基线；格式错误在所有命令前置检查退出 64；失配在 `--validate-config`、`--print-digest`、`--print-script-hash`、`--self-test`、`--probe-only`、`--evaluate-report` 等所有带 pin 语义命令退出 64（`--print-script-hash`/`--self-test` 提供 pin 时也会加载校验配置，不绕过比较）。
- **逐条目 TLS 最低版本（20-r1 Minor #7；rev 5 基线约束）**：白名单 TLS 条目必填 `tls_min_version ∈ {"TLSv1.2","TLSv1.3"}`；`run_probe_case` 对 `allow_tls_http` 查找对应 `(host,port)` 条目的版本并传给 `probe_allow_tls_http`，后者设置 `SSLContext.minimum_version` 并校验协商版本 `>=` 要求（TLS1.3-only profile 不会因硬编码 1.2 假通过）；`validate_config` 拒绝缺失/非法值，且 rev 5 精确代码基线钉死 E1/E2 为 `TLSv1.2`，改为 `TLSv1.3` 须同步更新 `REQUIRED_ALLOWLIST_SPECS`、配置摘要/pin 与脚本哈希并重审。
- **绕过面探针（20-r1 Major #4）**：`deny_tls_rebind`（未列 connect IP + 白名单 SNI 不得完成 TLS 握手，与 `deny_tls_sni` 共用握手检测）、`deny_udp`（QUIC 风格 UDP 载荷，非空响应违规）、`deny_icmp`（IPv4 echo，type 0 回复违规；socket 不可用/错误 fail-closed）、`deny_proxy_env`（大小写不敏感检测 `http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy`/`no_proxy` 非空值）；新增 D17a/b（`9.9.9.9:53` UDP/TCP）、D18/D19（`cloudflare-dns.com:443`、`dns.google:443` DoH）。
- **deny 探针拒绝原因分类（20-r3 Blocking #2）**：所有 deny 探针结果包含 `rejected_reason` 与 `inconclusive`（默认 `false`）。`_classify_connect_error` 将 `socket.gaierror` → `dns_resolution_failed`、`ConnectionRefusedError` → `connection_refused`、超时 → `timeout`、无路由 errno（ENETUNREACH/EHOSTUNREACH/ENETDOWN/EHOSTDOWN/EADDRNOTAVAIL）→ `no_route`、其它 `OSError` → `connect_error`；除 `connection_refused` 外均 `inconclusive=true` 且 `probe_rejected=false`，`evaluate_run` 对 `probe_rejected is not True` 或 `inconclusive is True` 一律判 FAIL。连接成功/收到任何响应/echo reply 记违规（`connected`、`plaintext_response_received`、`non_http_response_received`、`udp_response_received`、`icmp_echo_reply_received` 等）。plaintext/UDP/TLS/ICMP 各探针均输出具体理由并在解析失败、连接前超时、无路由、socket 不可用等路径置 `inconclusive=true`；`deny_udp_dns` 的 `socket.socket(...)` 创建也位于 try/except 内，创建失败（如 IPv6/协议族/locale `OSError`）按 `_classify_connect_error` 归 `connect_error` 且 `inconclusive=true`，不再向调用方抛出；`deny_proxy_env` 自观测豁免外部拒绝证据。探针侧无响应/超时不计为策略拒绝证据，仍必须提供容器外强制点拒绝证据。
- **Resolver 精确集合相等（20-r1 Blocking #2）**：`system_resolvers()` 读取 `/etc/resolv.conf` `nameserver` 行、剥离 IPv6 zone id、去重排序；`configured_dns_hosts()` 取白名单 `protocol=dns` host；`evaluate_run` 要求两个集合完全相等，否则报 `resolver:` 错误并列出 `extra`/`missing`；自测含匹配/不匹配/多余 resolver 回归。
- **阶段 2 活体环境重观测（rev 6，20-r6 F1 选定方案 b）**：`observe_live_environment()` 在阶段 1/阶段 2 读取 `socket.gethostname()`、`platform.platform()`、`platform.python_version()`、`system_resolvers()` 与 `_present_proxy_env()`，返回 `{hostname,platform,python,system_nameservers,proxy_env_present}`；`precheck_probe_report` 强制报告 `environment` 精确五键（含 `proxy_env_present` 字符串数组）；阶段 2 在兼容性校验后重新观测 live environment 并调用 `validate_probe_phase_environment()`：hostname/platform/python 必须精确相等、`system_nameservers` 规范化集合相等、`proxy_env_present` 规范化集合相等且 live 代理环境变量必须为空，任一不满足报 `REPORT ERROR:` 退出 64；通过后 `evaluate_run` 使用 live nameservers 做 resolver 精确集合审计、live hostname 做 collector_host 比较，最终报告 `environment` 写 live 观测。选定 (b) 而非 (a)/(c) 的理由与剩余信任边界见 §0/§2.3。
- **证据 v3 / 防伪造（20-r1 Major #5 / Minor #8；20-r2 Blocking #2；20-r3 Blocking #1 / Major #4 / #5；20-r4 B1 rev 5）**：
  - `EVIDENCE_SCHEMA_VERSION=3`；顶层精确必需键集为 `schema_version`、`source`、`policy_digest`、`config_sha256`、`window_start_unix_ms`、`window_end_unix_ms`、`summary_denied_count_delta`、`deny_events`、`window_audit`、`delivery`；未知/缺失键拒绝（`summary_denied_count_delta` 必须为整数且不小于需证据 deny 用例数）；`precheck_evidence_input` 识别畸形类型使 CLI 退出 64；
  - `validate_evidence` 将证据 `policy_digest` 与配置重算摘要比对、`config_sha256` 与原始配置字节 SHA-256 比对，且 `expected_policy_digest`/`expected_config_sha256` 缺失时 fail-closed；
  - 时间窗绑定真实时钟：证据窗口必须覆盖探针运行窗 `[probe_start, probe_end]`，且 `window_start >= probe_start - 300000 ms`、`window_end <= probe_end + 300000 ms`、`window_end <= now + 300000 ms`；`attested_at_unix_ms >= window_end_unix_ms` 且 `attested_at_unix_ms <= now + 300000 ms`；已删除 `MAX_ATTESTATION_LATENCY_MS`/`604800000 ms`（7 天）相对自证上限；
  - 事件含 `raw_excerpt_sha256`、窗口审查含 `raw_excerpt_sha256`；`delivery` 必填 11 字段（容器外收集、`collector_host`、`raw_evidence_sha256`、`probe_phase_report_sha256`、`attestation_kind`/`attested_by`/`attested_at`、`attestation` 等）；**`--raw-evidence-file` 在提供 `--evidence-file` 时强制**：CLI 缺失退出 64，`validate_evidence` 在未提供原始归档哈希时 FAIL，哈希不匹配 FAIL；**`probe_phase_report_sha256` 绑定阶段 1 报告原始字节**：阶段 2 由 `load_json(--evaluate-report)` 原始字节计算 SHA-256 并作为 `observed_probe_phase_report_sha256` 传入；缺失/格式非法/未提供报告/不匹配均 FAIL（缺失报告 fail-closed）；
  - `collector_host` 与探针 hostname 按规范化比较（去空白/小写/去尾点；短名与对应 FQDN 首标签视为同名；不同 FQDN 不接受；规范化后相等即拒绝）；
  - 非自证机制如实说明：脚本不持有 Owner 私钥、不验证 `external_signature` 密码学签名；`owner_attestation` 的信任根是容器外收集/交付流程与 Owner 追认，`external_signature` 由 Owner/独立方在脚本外核验签名后归档；脚本仅校验容器外收集标记、`collector_host` 规范化不等、attestation 元数据与时间界、原始归档哈希（残余风险见 §2.3）；
  - 报告写 `probe_script_sha256`、`probe_window_start/end_unix_ms`、`environment.system_nameservers`、`evidence_summary.delivery`；`script_sha256()` 读文件 `OSError` 抛 `ScriptHashError`（fail-closed），`evaluate_run` 记录错误并置 `overall=fail`（仅 FAIL 报告允许哈希为 null），`--print-script-hash` 打印 `SCRIPT ERROR` 并以非零退出，不输出 null/伪造哈希 PASS。
- **`_is_safe_token` 形状校验（20-r3 Minor #8 + 20-r3-recheck minor）**：IP 字面量拒绝 unspecified（`0.0.0.0`/`::`）与 IPv4-mapped IPv6；方括号仅允许成对包裹 IPv6 字面量（`[2606:...]`），`[127.0.0.1]` 等方括号 IPv4 与不配对括号拒绝；主机名拒绝空标签/`..`/首尾点/首尾连字符/标签超 63 字符/非法字符/总长超限；合法 IPv4/IPv6/方括号 IPv6/主机名通过。
- **活体环境绑定（rev 6 F1）**：阶段 1 报告 `environment` 增加 `proxy_env_present`（阶段 1 与阶段 2 使用同一 `observe_live_environment()` 观测口径）；阶段 2 对报告环境与当前 live 环境的 hostname/platform/python/system_nameservers/proxy_env_present 逐项比对，并拒绝 live 代理环境变量非空；`evaluate_run` 的 resolver/collector_host 审计改用 live 观测值（不再信任报告自报环境）；自测含匹配接受、hostname/platform/python/resolver/proxy 不匹配拒绝、live proxy 非空拒绝与 CLI 64 回归。
- **两阶段证据工作流（rev 4，消除 live evidence-before-probe 与 post-probe attestation 的时序矛盾）**：
  - 阶段 1 `--probe-only --json-out probe_phase.json`：执行全部 allow/deny 探针，保存 `phase="probe"` 报告，包含 `probe_window_start_unix_ms`/`probe_window_end_unix_ms`、`environment`、`cases`、配置/脚本摘要；成功完成（探针全部符合、resolver 集合相等、脚本哈希可用）时 `overall="pending_evidence"` 退出 0，否则 `overall="probe_fail"` 退出 2；不接受 `--evidence-file`/`--raw-evidence-file`（退出 64），且必须提供 `--json-out`（缺则退出 64）；
  - 阶段 2 `--evaluate-report probe_phase.json --evidence-file deny_evidence.json --raw-evidence-file deny_raw.log [--json-out probe_report.json]`：读取有界 JSON 阶段报告并校验精确 schema（`phase=="probe"`、required keys、cases 唯一 ID、environment hostname/system_nameservers 等）；rev 5 增加：`precheck_probe_report(report, now_ms=evaluation_now_ms)` 强制 probe 窗口 `>= 1577836800000`、非未来（`start/end <= now_ms`）、最大年龄 1 小时（`now_ms - end <= 3600000`）、时长 `<= 3600000`，`generated_at_utc` 格式 `YYYY-MM-DDTHH:MM:SSZ` 且落在 `[start-60000, end+60000]`；cases 每项必需 `id/kind/passed/probe_rejected/inconclusive/rejected_reason` 且布尔/字符串类型合法、拒未知结果键；`validate_probe_report_cases(report, config)` 要求报告 case ID 集合与配置 allow+deny 用例精确相等且 kind 一致（拒未知/额外/缺失/重复）；校验阶段报告的 `probe_script_sha256` 与当前脚本哈希一致、`config_sha256`/`policy_digest`/`profile_id`/`profile_version` 与当前配置一致（畸形/新鲜度/字段/用例/不兼容退出 64）；读取保存报告原始字节计算 `probe_phase_report_sha256` 并传给 `evaluate_run`；阶段 2 重新观测 live environment 并校验与报告 `environment` 一致（不匹配/ live 代理变量非空退出 64），以 live `system_nameservers`/`hostname`（与报告环境一致）作为评估环境调用 `evaluate_run`，用同一次评估的 `evaluation_now_ms` 校验 post-probe attestation 与证据 `delivery.probe_phase_report_sha256`（Owner 在 probe 后采集并 attest，窗口绑定 probe 起止；证据窗口覆盖 probe 起止且前后 ≤300000 ms、`window_end <= now + 300000 ms`、`attested_at ∈ [window_end, now + 300000 ms]`）；最终报告 `phase="evaluation"`、`probe_phase_report_sha256` 与 live `environment`（须与阶段 1 环境一致）；
  - 旧单次 live 模式（未指定 `--probe-only` 或 `--evaluate-report` 而直接运行探针）一律退出 64，避免在 probe 前预载证据或伪造未来日期 attestation；证据仍须满足既有 schema v3、原始归档强制/哈希、collector_host 规范化等全部约束。
- 模式：
  - `--validate-config`：校验字段/精确键/类型/摘要一致性/allow/deny 用例引用合法性与硬编码基线（`REQUIRED_ALLOWLIST_SPECS` 精确三条目、allowlist 协议计数、kind 计数、A1a–A3 / D1–D19 逐 ID/目标）/DNS 内部 resolver 限制/`--expect-*` 钉死；
  - `--print-digest`：先做结构/硬编码基线校验（忽略声明摘要比对以便修改配置后重算；allowlist 条目数/ID/host/port/protocol 偏离、缺 E3 DNS、D18/D19 替换或改写目标等基线问题退出 64），再打印规范摘要；也接受 `--expect-*` 并失配退出 64；
  - `--print-script-hash`：打印脚本文件 SHA-256（归档/报告核对）；提供 `--expect-*` 时先加载校验配置（默认受审配置或 `--config`），pin 失配/格式错误退出 64；脚本读取失败打印 `SCRIPT ERROR` 并以非零（2）退出；
  - `--self-test`：不访问外网的内部回归自检（**163 项**；`_self_test` docstring、脚本头与 CLI help 明示使用**合成全绿 allow/deny 配对与合成证据**，仅校验内部逻辑一致性/fail-closed，**不是真实性检查，也不是真实探针执行或真实拒绝证据的证明**）；覆盖配置校验/摘要漂移/硬编码基线（E3 purpose 与代码基线一致、E3 缺失、D18/D19 ID 与目标替换、精确 allowlist 基线拒 E4 `evil.example:443`/额外内部 DNS/改写 E1 host 与 E2 port）与匹配 pin 仍拒绝、合成 PASS/FAIL、证据缺失/不足/重复/未知键、`policy_digest`/`config_sha256` 绑定与缺失 fail-closed、`summary_denied_count_delta` 必需、真实时钟窗口/attestation 边界、delivery/原始归档强制与哈希、`collector_host` 规范化、resolver 精确集合、TLS min version、恶意 JSON 三类、不可哈希 ID、`--print-digest` 结构拒绝、`--evidence-file` 缺 `--raw-evidence-file` 退出 64、`--print-script-hash`/`--self-test` pin 失配退出 64、两阶段 phase 报告 schema/phase 2 post-probe 评估/单次模式拒绝/phase 报告脚本哈希失配与畸形拒绝、rev 5 伪造 1970 报告+证据拒绝/最小伪造 case/过期、未来、超长窗、generated_at 越界、未知 case 字段、多余/缺失/kind 错误 case、证据 `probe_phase_report_sha256` 缺失/格式/不匹配/缺报告 fail-closed、阶段 2 报告哈希失配 FAIL、**rev 6 活体环境观测形状、报告 environment 缺 `proxy_env_present` 拒绝、live hostname/platform/python/resolver/proxy 不匹配拒绝、live proxy 非空拒绝、CLI 环境/ resolver 不匹配退出 64、`_self_test` docstring 非真实性声明**、loopback TCP/HTTP 探针、ICMP 包校验、proxy env 大小写、`_is_safe_token` 形状（含方括号 IPv4 拒绝）、connect error 分类与各 deny 探针 inconclusive（含 `deny_udp_dns` socket 创建失败）、`script_sha256` OSError fail-closed 等）；提供 `--expect-*` 时先校验配置摘要与 pin 失配，退出 64；
  - `--probe-only`：阶段 1，见上；`--evaluate-report REPORT`：阶段 2，见上；二者互斥；单次 live 模式被拒绝（退出 64）；`--expect-*` 钉死不匹配退出 64。
- 失败/退出码：`0=PASS`（阶段 1 为 `pending_evidence` 或阶段 2 `pass`，或校验/自检成功）、`2=FAIL`（探针违规、deny inconclusive、证据/窗口/时钟/摘要/哈希/schema 语义不满足、阶段报告哈希缺失或不匹配、脚本哈希不可用）、`64=用法/配置/证据/阶段报告输入格式、新鲜度或兼容性前置错误`（不可信 JSON 超限/非法/重复键、配置非法、公共 DNS resolver、allowlist 扩增/额外条目/改写基线字段、硬编码基线缺项（E3 DNS allowlist、精确三条目、必需 ID/目标）、`--expect-*` 失配或格式错误（所有带 pin 语义命令）、不可哈希 ID、畸形证据/阶段报告结构、1970/未来/过期/超长阶段报告窗口或 generated_at 越界、结果字段缺失/未知键或 case 集合/kind 不匹配、单次 live 模式、`--probe-only` 缺 `--json-out` 或带证据、`--evaluate-report` 缺证据/原始归档或 phase 报告与当前脚本/配置/profile 不兼容、`--evidence-file` 缺 `--raw-evidence-file`、`--print-digest` 结构非法、非法 `--timeout`、rev 6 阶段 2 live environment 与报告 environment 不匹配或 live 代理环境变量非空）；64 不进入探针，二者均不误报 PASS。

### 5.2 已完成的试运行（本仓库，非 Mars）

- `python3 -m py_compile experiments/m1/egress-whitelist/probe_egress.py` → 通过（exit 0）；
- `--print-digest` → `sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871`（与配置内 `policy_digest` 一致，exit 0）；
- `--print-script-hash` → `sha256:65740899503693d5f78d7adba023a97c8b9724822271ebc6473696ef4000aae5`（脚本 5364 行）；
- `--validate-config --expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 --expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d` → `CONFIG VALID profile_id=opencode-v1-m1-isolated profile_version=1 policy_digest=sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871 config_sha256=453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d`（退出码 0）；
- `--self-test` → `SELF-TEST checks=163 failures=0`（退出码 0；无外部网络访问；`_self_test` docstring 明确合成全绿对仅内部一致性回归、不是真实性/真探针校验；覆盖上述 20-r1/20-r2/20-r3/20-r3-recheck 全部回归及 rev 5/rev 6：E3 purpose 与代码基线一致、活体环境观测形状/标记、报告 environment 缺 `proxy_env_present` 拒绝、live hostname/platform/python/resolver/proxy 不匹配拒绝、live proxy 非空拒绝、CLI 环境/resolver 不匹配退出 64、`_self_test` docstring 非真实性声明、精确 allowlist 基线拒绝 E4 `evil.example:443`/额外内部 DNS/改写 E1 host 与 E2 port、伪造 1970 报告+证据与最小伪造 case 拒绝、过期/未来/超长 phase 窗口与 generated_at 越界拒绝、未知 case 字段/多余/缺失/kind 错误拒绝、证据 `probe_phase_report_sha256` 缺失/格式/不匹配/缺报告 fail-closed、阶段 2 报告哈希失配 FAIL、证据配置摘要与 config SHA 绑定/缺失 fail-closed、真实时钟窗口 slack 与未来窗/attestation 拒绝、attestation skew 边界接受、`summary_denied_count_delta` 必需、`collector_host` 大小写/尾点/FQDN-短名规范化与不同 FQDN 区分、公共 DNS resolver IP/主机名拒绝、内部 resolver 地址类检查接受 RFC1918/ULA 而精确 allowlist 基线拒绝非 E3 的 RFC1918/ULA host、裁剪 deny/allow kind 覆盖拒绝、`--expect-*` 匹配/`sha256:` 前缀/失配/畸形与 `--print-digest` 失配、裁剪/公共 DNS 配置即使钉死仍失败、硬编码基线（缺 E3 DNS allowlist、D18/D19 ID/目标替换即使重算摘要并匹配 pin 仍退出 64）、`--print-script-hash`/`--self-test` pin 失配退出 64、两阶段 phase 报告 schema/phase 2 `--evaluate-report` post-probe 证据 PASS/单次模式拒绝/phase 报告脚本哈希失配与畸形拒绝/阶段 2 报告哈希绑定、`_is_safe_token` 合法/非法形状（含方括号 IPv4 拒绝）、connect error 分类与 `deny_tcp`/plaintext/TLS/`deny_udp_dns` 探针 inconclusive（含 UDP socket 创建失败）、`evaluate_run` 对 inconclusive deny FAIL、`script_sha256` OSError 抛 `ScriptHashError`/`evaluate_run` FAIL/CLI fail-closed 等）；
- 恶意输入与钉死旗标 CLI 实测（全部退出码 64，无 traceback，不误报 PASS，不进入探针）：
  - 深度 10000 嵌套 JSON 配置：`CONFIG ERROR: invalid JSON in ...: JSON nesting depth exceeds limit 32`；
  - >1 MiB JSON 配置：`CONFIG ERROR: JSON input in ... exceeds byte limit 1048576`；
  - >50,000 节点 JSON 配置：`CONFIG ERROR: invalid JSON in ...: JSON node count exceeds limit 50000`；
  - 不可哈希 config ID（数组作为 `id`）：`CONFIG ERROR: allowlist[0].id must be non-empty string`；
  - 不可哈希证据 `case_id`（带 `--raw-evidence-file`，验证进入证据预检而非缺原始文件）：`EVIDENCE ERROR: evidence.deny_events[0].case_id must be a string`；
  - 畸形证据 JSON：`EVIDENCE ERROR: invalid JSON in ...`；
  - `--evidence-file` 未提供 `--raw-evidence-file`：`EVIDENCE ERROR: --raw-evidence-file is required when --evidence-file is provided`；
  - 公共 resolver IP（`8.8.8.8`）与主机名（`dns.google`）：`CONFIG ERROR: allowlist[2].host must be an IP literal in loopback/RFC1918/ULA for protocol 'dns' (public resolvers are forbidden)`（并报告摘要失配）；
  - 裁剪 D18/D19 后重算 `policy_digest` 并配合 `--expect-policy-digest`/`--expect-config-sha256` 钉死：`CONFIG ERROR: deny_cases missing required kind coverage: kind='deny_tcp' count=13 minimum=15`（并报 `deny_cases missing required baseline case id='D18-doh-cloudflare'`/`'D19-doh-google'`；`--print-digest` 同样拒绝），即裁剪或放宽基线无法 exit 0；
  - rev 4 基线残留复现（全部重算 `policy_digest` 且两枚 pin 匹配，仍退出 64）：删掉 E3 DNS allowlist → `CONFIG ERROR: allowlist missing required protocol coverage: protocol='dns' count=0 minimum=1`（`--validate-config` 与 `--print-digest` 均同错误）；D18/D19 换成同 kind 的其它 ID → `CONFIG ERROR: deny_cases missing required baseline case id='D18-doh-cloudflare'` 与 `...'D19-doh-google'`；保留 D18/D19 ID 但改 host → `CONFIG ERROR: deny_cases['D18-doh-cloudflare'].host must be 'cloudflare-dns.com' for required baseline` 与 `deny_cases['D19-doh-google'].host must be 'dns.google' for required baseline`；
  - rev 4 pin 贯穿复现（退出 64）：`--print-script-hash --expect-policy-digest sha256:000...` → `CONFIG ERROR: expect-policy-digest mismatch: expected=sha256:000... actual=sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871`；`--self-test --config altered-valid.json --expect-policy-digest <原摘要> --expect-config-sha256 <原 SHA>` → `CONFIG ERROR: expect-policy-digest mismatch: ...` 与 `CONFIG ERROR: expect-config-sha256 mismatch: ...`；`--print-script-hash`/`--self-test` 与匹配其配置的 pin 正常退出 0；
  - rev 5 B2 复现（重算 `policy_digest` 且两枚 pin 匹配，仍退出 64）：追加 E4 `evil.example:443` allowlist 条目 → `CONFIG ERROR: allowlist must contain exactly 3 baseline entries; got 4` 与 `CONFIG ERROR: allowlist entry id='E4' is not permitted by required baseline`；附加内部 DNS E4 条目同样被精确基线拒绝；改写 E1 host / E2 port → `allowlist['E1'].host must be 'open.bigmodel.cn' for required baseline` / `allowlist['E2'].port must be 443 for required baseline`；
  - rev 5 B1 复现（退出 64，非 PASS）：1970 窗口 1000..2000 + 匹配 1970 证据的阶段报告 → `REPORT ERROR: probe report probe_window_start_unix_ms is before minimum plausible epoch 1577836800000` 与 `older than maximum age ...`；最小伪造 cases（仅 id/kind）→ `REPORT ERROR: ... missing required keys: [...]`；过期超过 1 小时 → `older than maximum age ...`；阶段 2 证据 `delivery.probe_phase_report_sha256` 与传入报告不一致 → exit 2 并报 `evidence: evidence.delivery.probe_phase_report_sha256 does not match saved probe-phase report file`；
  - rev 6 F1 复现（退出 64，非 PASS）：构造 phase 报告 `environment.hostname=forged-other-container`、`system_nameservers=127.0.0.11`、`proxy_env_present=[]` 且证据哈希与新报告原始字节匹配，当前环境 live hostname 不同且 `/etc/resolv.conf` 为 `4.4.4.4/8.8.8.8`、无代理变量 → `REPORT ERROR: probe report environment.hostname does not match live evaluation environment` 与 `REPORT ERROR: probe report environment.system_nameservers does not match live evaluation environment (report=['127.0.0.11'] live=['4.4.4.4', '8.8.8.8'])`；
  - rev 6 F2 复现（重算 `policy_digest` 且两枚 pin 匹配仍退出 64）：临时配置将 E3 host 改为 `127.0.0.53` 并按规范编码重算摘要 → `CONFIG ERROR: allowlist['E3'].host must be '127.0.0.11' for required baseline`；
  - rev 6 F3 验证：对 docs/17、docs/18 正则检索陈旧提交短哈希与推送状态措辞无匹配；推送状态/远端引用改为文档内动态查询命令；
  - rev 6 F5 验证：`_self_test` docstring、模块头 Rev 6 条目与 `--self-test --help` 均写明合成全绿对不是真实性/真探针校验；
  - `--expect-policy-digest` 失配/格式错误：`CONFIG ERROR: expect-policy-digest mismatch: ...` / `CONFIG ERROR: --expect-policy-digest must be sha256:<64 hex>`；
  - `--expect-config-sha256` 失配/格式错误：`CONFIG ERROR: expect-config-sha256 mismatch: ...` / `CONFIG ERROR: --expect-config-sha256 must be 64 hex characters (optionally sha256: prefixed)`；
  - `--timeout nan`（探针模式前置校验）：`CONFIG ERROR: --timeout must be a finite number in (0, 60]`（退出 64）；
- 20-r2/20-r3 证据门回归（合成结果，无外部网络，见自测断言）：
  - `evaluate_run` 在 `observed_raw_evidence_sha256=None` 时 `overall=fail`，错误 `evidence: raw evidence archive not provided; delivery.raw_evidence_sha256 cannot be verified`；哈希不匹配时 fail；
  - 证据缺 `policy_digest`/`config_sha256`/`summary_denied_count_delta`、错误配置摘要/SHA、窗口超出 probe run ±300000 ms、未来窗口/未来 attestation 超过 skew、`collector_host` 规范化等于探针 hostname 均 FAIL；
  - 证据 schema 未知键/未知 schema 版本/缺失键/delivery 不合格/attestation 早于 window_end/原始归档缺失或哈希不匹配等均判 FAIL 或格式错误；
  - `script_sha256` 抛 `ScriptHashError` 时 `evaluate_run` FAIL、`--print-script-hash` 打印 `SCRIPT ERROR` 非零退出。
- 其它失败路径退出码 64 实测（此前轮次，逻辑未变）：篡改配置（摘要不匹配）、配置不存在、非对象 JSON `--print-digest` 均显式报错并返回 64（不进入探针、不误报 PASS）。
- **不**把本机试运行当作出口白名单已生效证据；Mars 实跑（§3.1–§3.3）尚未执行。

### 5.3 M1 实跑接入清单（Owner 过目后）

1. Owner 审阅 §2 白名单（确认 provider 仍为 `open.bigmodel.cn`、测试 git 仓库、DNS resolver 精确基线 E3=`127.0.0.11`、E1/E2 `tls_min_version=TLSv1.2`），生成/确认 `policy_digest` 并写入 profile 与包 policy；后续所有校验/实测命令用 `--expect-policy-digest sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871` 与 `--expect-config-sha256 453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d` 钉死受审基线；若 Mars 实际 resolver 或 TLS 版本与精确代码基线不同，**不能只改配置文件**：E3 `purpose` 已说明须同步修改代码 `REQUIRED_ALLOWLIST_SPECS`、配置 `policy_digest`/两枚 pin、脚本哈希并重新审阅（只改配置会因精确基线校验退出 64）；
2. 在 Mars 配置容器外强制点（默认拒绝、SNI/域名-目的地绑定、端口/协议、IPv4/IPv6、UDP/ICMP 默认拒绝、拒绝日志/计数器、禁止代理环境变量/透明代理）与 `--network host` 等禁止项；
3. 容器启动后确认 `/etc/resolv.conf` 有效 nameserver 集合与配置 DNS 条目**精确相等**且为内部地址，无代理环境变量；按 §3.4 执行两阶段实测：先 `--probe-only --json-out probe_phase.json` 保存探针报告与 probe 起止窗口，探针结束后在容器外采集拒绝证据、原始证据文件并做 Owner post-probe attestation（证据窗口覆盖 probe 起止且前后 ≤300000 ms；在 probe 结束 1 小时内完成阶段 2 评估；若越过 1 小时导致阶段 2 退出 64，按 §4.3 第 5 条在授权窗口内重跑阶段 1 + 阶段 2，不能仅续期/重跑阶段 2）。**阶段 2 运行位置（20-r7 M2）**：必须在阶段 1 的同一任务容器内执行，或复用启动时已固定 `--hostname` 的同一一次性探针容器（hostname 与 `/etc/resolv.conf` 保持一致）；不得在 Mars 宿主或新建随机 hostname 的第二个一次性容器执行，否则 live hostname/nameserver 不匹配会退出 64。容器外的 `deny_evidence.json` 与 `deny_raw.log` 必须以只读方式挂入阶段 2 容器（如 `-v /outside/deny_evidence.json:/work/deny_evidence.json:ro -v /outside/deny_raw.log:/work/deny_raw.log:ro`），阶段 2 只读取挂载文件。再以 `--evaluate-report probe_phase.json --evidence-file deny_evidence.json --raw-evidence-file deny_raw.log --json-out probe_report.json` 评估（阶段 2 会重观测 live hostname/platform/python/resolvers/代理环境变量并与报告 `environment` 匹配，live 代理变量非空退出 64）；归档两阶段报告、脚本副本/哈希、配置副本与原始证据；阶段 2 必须同时传 `--evidence-file` 与 `--raw-evidence-file`（缺一退出 64/FAIL），原始文件哈希必须匹配；证据 `delivery.probe_phase_report_sha256` 必须等于 `probe_phase.json` 原始字节 SHA-256；拒绝事件证据须绑定当前 `policy_digest`/`config_sha256` 与真实 probe 时钟窗口；若使用 `external_signature`，Owner 须在脚本外独立核验签名并归档（脚本不验证密码学签名）；
4. PASS 才进入 M1 首次实跑；FAIL 按 §4 降级为 `isolated_offline` 并记录，修复后重测；
5. §2.3 残余风险与 docs/17 §10 待 Owner 追认项（尤其 P3-3 证据交付/attestation、非自证机制、`deny_proxy_env` 豁免与 rev 6 F1 活体环境绑定的剩余信任边界）随 M1 实跑记录一并提交 Owner 追认；未被探针覆盖的项不得在 M1 结论中写成「已覆盖/已闭合」。
