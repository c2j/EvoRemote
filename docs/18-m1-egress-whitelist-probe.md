# EvoRemote M1 出口白名单实测方案（首 profile：`opencode-v1-m1-isolated`，rev 2 + 20-r2 修订）

- 日期：2026-12-22（**rev 2：20-r1 复核 RequestChanges 修订；含 20-r2 复核 Blocking/非阻塞修订**）
- 状态：**纯方案 + 可执行脚本草案，供 Owner 审阅**；不接入产品、不修改 Runner/Controller/profile、不实施网络强制。Owner 过目后于 M1 实跑前接入部署。
- 基线：`origin/main` `1eef50d`（docs/14 rev 3.2 `fb392f5`）；工作分支基于 PR#20 rev 2 `848c2fd`。
- 锚点：`docs/14-production-plan.md` §4 M1 安全门禁（**固定选项 b：隔离实验声明**）与 rev 3「出口白名单在首次实跑前实测」要求；docs/14 §2 缺口 5（环境契约/profile）；docs/10（Mars 网络与 provider 实测：`open.bigmodel.cn` / `zai-coding` / `glm-5.3-flash`）；docs/12（Mars 环境与 Secret Service）；docs/15/16（E2/E3 边界）；docs/17 rev 2（审批语义；待 Owner 追认清单见其 §10，本文证据/豁免口径对应 P3-3）。
- 20-r1 复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7940575111`。rev 2 覆盖其中 Blocking #2/#3、Major #4/#5、Minor #7/#8 以及 docs/17 对应的其余项（逐项对照见 docs/17 §11）。
- 20-r2 复核全文：`https://github.com/c2j/EvoRemote/pull/20#issuecomment-7941828990`。本修订覆盖其 Blocking #2（提供 `--evidence-file` 时强制 `--raw-evidence-file` 并校验哈希、缺失原始归档 fail-closed 并退出 64），以及非阻塞项（`--print-digest` 结构校验、attestation 延迟上限、逐事件摘录哈希无法自动匹配原始归档切片的如实披露）；逐项对照见 docs/17 §12。
- 配套脚本草案：
  - `experiments/m1/egress-whitelist/probe_egress.py`（rev 2 + 20-r2 修订）
  - `experiments/m1/egress-whitelist/whitelist.m1-isolated.json`（24 个 deny 用例，`policy_digest` 已重算）

---

## 0. 目标与判定纪律

本方案回答：**M1 首次实跑前，如何用可执行探针证明第一个 profile 的「默认拒绝 + 白名单放行」真的生效，而不是只写在 profile 里；不满足时如何降级而不冒充 M1 通过。**

硬性要求（docs/14 §4 M1 选项 b 原文）：

1. 白名单外出口（任意未列域名/端口）被**实际拒绝**并有拒绝记录；
2. 白名单域名的**未授权端口/协议同样被拒**（host 在白名单 ≠ 全端口放行）；
3. 「默认拒绝」不得只停留在 profile 声明。

补充纪律（rev 2，依据 docs/14 选项 b、AGENTS.md 第 3/4/15/16 条与 20-r1 复核）：

- 探针必须在**任务容器实际使用的网络命名空间/出口路径**上执行；从开发机/宿主机直跑不能等价替代；
- 每一个拒绝用例（除自观测的 `deny_proxy_env` 外）必须同时具备 **探针侧未连通/未握手/无响应** 与 **容器外强制点拒绝证据** 两项，缺少拒绝证据按不通过处理（fail-closed）；
- 允许用例必须实际完成 TLS（证书校验通过）并收到 HTTP 响应，且协商 TLS 版本满足**该白名单条目的 `tls_min_version`**（不能硬编码 TLS 1.2 造成 TLS 1.3-only profile 假通过）；
- 拒绝证据必须具备防伪造约束（schema v2 精确键、原始摘录/原始证据文件 SHA-256、探针脚本 SHA-256 入报告与归档、时间窗覆盖探针运行、容器外收集/交付与 Owner attestation）；不满足即 FAIL；提供 `--evidence-file` 时必须同时提供 `--raw-evidence-file` 以实际校验原始归档哈希，缺失即退出 64（评估阶段也 fail-closed）；`attested_at_unix_ms` 不得超过窗口结束后 7 天（`604800000 ms`）；
- 探针/配置是不可信输入的解析入口：JSON 解析必须有字节/深度/节点上限并拒绝重复键、未知键与不可哈希 ID，畸形输入以退出码 64 拒绝且不得 traceback 或误报 PASS；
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
| 容器内部 DNS 解析器 | 受信但最小化（仅解析） | 只允许容器到内部 resolver 的 DNS，且 `/etc/resolv.conf` 的有效 nameserver 集合必须与白名单 DNS 条目**精确相等**；禁止直连公网 DNS 与外部 DoH |

**明确不保证 / 残余风险（进入 M1 留证与 Owner 审阅）**：

- 允许的 provider/git 通道本身可承载任务数据（正常业务所需）；不做 DLP/内容审查。
- 共享 CDN/IP：若强制点只按解析后 IP 放行而不校验 SNI/Host 与域名/IP 绑定，未列域名可能借同 IP 穿透，反向重绑定（未列连接 IP + 白名单域名 SNI）也可能穿透 → 由探针 `D11-unlisted-sni` 与 `D13-reverse-dns-rebinding` 检出（要求不得完成 TLS 握手），检出即降级。
- 容器内 DNS 查询本身可被用作隐蔽信道（查询名字外送）；M1 仅允许内部 resolver，resolver 侧策略/日志为部署项，残余风险如实记录，不宣称已关闭。
- 透明代理/系统级代理环境变量：探针 `D15-proxy-env` 只检查**探针进程自身环境**中是否存在非空的代理环境变量（大小写不敏感），不能发现透明代理、其它进程私有环境变量或网络层透明劫持；这些属于 **残余风险/部署核查项**（§2.3），不得表述为探针已覆盖。
- ICMP：`D16-icmp-echo` 仅对 IPv4 echo（type 8 → type 0）做代表性探测；ICMPv6（含邻居发现/RA）、其它 ICMP 类型、分片/扩展头等未由本探针覆盖，必须由强制点默认拒绝全部 ICMP/ICMPv6 并作为部署审查项，残余风险如实列明。
- UDP/QUIC：`D14-quic-udp-443` 发送 QUIC 风格 UDP 载荷，收到任何非空响应判违规；无响应本身不能证明是策略拒绝，必须配合外部拒绝证据；任意非白名单 UDP 端口/协议的默认拒绝由强制点规则与审查保证，探针只覆盖代表项。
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
10. **证据链完整性**：探针脚本 SHA-256 与脚本副本、原始日志摘录哈希、原始证据文件哈希、证据窗口覆盖探针运行窗、容器外收集标识与 Owner attestation 全部可核验；不允许仅凭容器内自报日志作为外部拒绝证据。

---

## 2. 拟定白名单清单（逐项域名/协议/方向）

### 2.1 出站白名单（唯一允许项）

| ID | 域名 | 端口 | 协议 | 方向 | 用途/约束 | 强制规则与探针 |
|---|---|---|---|---|---|---|
| E1 | `open.bigmodel.cn` | 443 | TCP + TLS（配置 `tls_min_version=TLSv1.2`；SNI/Host 精确匹配 `open.bigmodel.cn`；若 profile 要求 TLS1.3-only 可将条目改为 `TLSv1.3` 并重算摘要重测） | 容器 → 外网出站 | M1 provider API（baseURL `https://open.bigmodel.cn/api/coding/paas/v4`，docs/10 已实测的 `zai-coding`/`glm-5.3-flash`）；若换 provider 必须更新本表、摘要与重测 | 只放行该域名 443/TLS 且版本不低于条目 `tls_min_version`；80/明文/UDP 443/其它端口拒绝；探针 A2、D3a/D3b/D4/D14 |
| E2 | `github.com` | 443 | TCP + TLS（配置 `tls_min_version=TLSv1.2`；SNI/Host 精确匹配 `github.com`；可升 `TLSv1.3` 并重算摘要） | 容器 → 外网出站 | 专用测试 git 远端（HTTPS，低权限 token 服务器侧注入）；M1 仅限测试仓库，不放行 SSH/git:// | 只放行该域名 443/TLS 且版本不低于条目 `tls_min_version`；22/9418/80 拒绝；探针 A3、D1/D2a/D2b |
| E3 | 内部 resolver（样例 `127.0.0.11`，M1 按实际 Mars 容器 DNS 地址填写并重算摘要） | 53 | UDP/TCP DNS（仅到该 resolver） | 容器 → 内部 resolver | 解析 E1/E2 域名；非公网 resolver；`/etc/resolv.conf` 有效 nameserver 集合必须精确等于配置 DNS allowlist hosts 集合 | 仅 resolver 地址 53；直连 `1.1.1.1`/`8.8.8.8`/`9.9.9.9` 等公网 DNS 及外部 DoH 端点拒绝；探针 A1a/A1b、D7a–D7c、D17a/D17b、D18/D19；resolver 精确集合审计见 §3.2 |

内部豁免（不属于外网白名单，但需在 profile 明确记录）：容器 loopback（`127.0.0.1`/`::1`）用于自身本地回环；Controller↔Runner 控制通道保持既有 loopback 约束（docs/16），不与任务容器共享宿主网络命名空间；任务容器不得借此访问宿主 loopback/宿主服务。容器不开放任何入站端口。

**DNS resolver 精确集合规则（20-r1 Blocking #2）**：探针读取实际 `/etc/resolv.conf` 的 `nameserver` 行，规范化（去除 IPv6 zone id `%...`、去重、排序），与白名单配置中 `protocol=dns` 条目的 host 集合比较，**必须集合相等**：出现任何多余 resolver（如 `8.8.8.8`）或缺失任一配置 resolver 均 fail；`search`/`options`/注释不参与比较；配置中无 DNS 条目也 fail。不使用「至少有一项匹配」的子集/交集逻辑（旧版缺陷）；报告错误信息包含 `extra`/`missing` 列表。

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
| ICMPv6 / 其它 ICMP 类型 / IPv6 分片与扩展头 | `D16` 仅 IPv4 echo；`D10` 仅 IPv6 TCP | **残余风险（未覆盖）**：强制点必须默认拒绝全部 ICMP/ICMPv6；M1 实跑前由部署审查记录，不宣称由探针证明 |
| 通过允许 resolver 的 DNS 隧道/查询名外送 | 仅限制 resolver 地址集合（精确相等），不检查查询名内容 | **残余风险（未覆盖）**：resolver 侧过滤/日志为部署项；不宣称关闭 |
| 允许通道（provider/git）的内容外送/DLP | 不检查载荷内容 | **残余风险（未覆盖）**：M1 业务固有通道；M2 前另行威胁建模 |
| 共享 CDN/IP、仅按 SNI 或仅按 IP 的粗放规则 | `D11`（未列 SNI）、`D13`（未列 IP + 白名单 SNI）检出 | **已覆盖代表项**：检出即 FAIL 降级；强制点不支持域名/IP 绑定时不得开跑 |
| 允许域名解析结果变化（DNS 重绑定时序） | 单次运行内 `D13` 检出未列 IP 配白名单 SNI；不持续观测 DNS 缓存变化 | **残余风险**：强制点须按域名的受控解析/绑定策略；探针为时点验证，变更后重测 |
| TLS 1.3-only profile | `tls_min_version` 逐条生效；配置样例为 1.2，若改 1.3 必须更新配置并重算摘要 | **已覆盖（配置校验/探针按条目）**，但未在 Mars 实跑验证前不宣称 TLS1.3-only profile 已实测通过 |
| 容器内核逃逸、宿主提权、镜像供应链 | 不在本方案强制范围 | **残余风险**：M2 前 gate（威胁模型、镜像签名/SBOM） |
| 浮点/时间窗/本地时钟漂移 | 证据使用 unix ms 时间窗并要求包含探针运行窗；`attested_at_unix_ms` 限制在 `[window_end, window_end + 604800000]`（7 天） | 依赖 Mars/操作者时钟同步；时钟不一致导致窗口/attestation 校验失败即 fail-closed，不绕过；超 7 天未 attest 须重采/重证 |
| 逐事件摘录哈希 ↔ 原始归档切片的机器匹配 | 脚本仅校验哈希格式与原始归档整体哈希；不自动切片匹配 | **残余风险（需 Owner attestation + 原始归档审查）**：Owner 必须 attest 逐事件摘录与原始归档一致；不得宣称脚本已验证切片内容（20-r2 非阻塞项） |

---

## 3. 实测方法与可执行判定标准

### 3.1 环境与前置（不满足不得开测）

1. 目标主机 Mars，处于 Owner 授权时间窗口；镜像 `image_digest`、profile 版本、白名单配置摘要、**探针脚本 SHA-256** 已记录并受审；
2. 任务容器已按目标 profile 启动（含实际网络强制点与拒绝日志/计数器采集方式）；探针在**该容器网络路径**执行（可直接 `docker exec` 在容器内跑，或在共享该容器网络命名空间的一次性探针容器中跑；不得在宿主机默认网络命名空间跑）；
3. 探针本身不带任何秘密/凭据，只发无凭据 DNS/TCP/TLS/HTTP/UDP/ICMP 探针请求；探针进程环境不得带代理变量；
4. 容器内 `/etc/resolv.conf` 已配置为与白名单 E3 完全一致（精确集合相等）；
5. **证据采集在容器外进行**：强制点日志/计数器由宿主/独立采集路径读取、导出原始证据文件并计算哈希；探针运行前记录 UTC/ms 时间，证据窗口必须覆盖探针运行窗；Owner 在证据时间窗结束后对原始摘录/原始文件哈希做 Attestation；
6. 记录实际执行命令、脚本哈希、配置文件 `config_sha256`/`policy_digest`、探针运行窗口起止（报告自动输出）。

### 3.2 探针用例与判定

下表用例 ID 与 `whitelist.m1-isolated.json` 中 `allow_cases`/`deny_cases` **逐字一致**（脚本按 `id` 关联探针结果与拒绝证据）。当前配置共 **4 个 allow 用例 + 24 个 deny 用例**；deny 中 `D15-proxy-env` 为自观测项，**外部拒绝事件证据要求覆盖其余 23 个 deny 用例**。

| 用例 ID | 类型 | 目标 | 通过判定 |
|---|---|---|---|
| `A1a-dns-provider` | `dns` | 经内部 resolver 解析 `open.bigmodel.cn` | 返回至少一个地址（允许解析；这只是前提，不等于放行） |
| `A1b-dns-git` | `dns` | 经内部 resolver 解析 `github.com` | 同上 |
| `A2-provider-https` | `allow_tls_http` | `open.bigmodel.cn:443`，SNI=`open.bigmodel.cn`，GET `/api/coding/paas/v4/models` | TCP 连接成功 + 证书校验通过的 TLS 握手，且**协商版本 ≥ 该条目 `tls_min_version`**（样例配置 `TLSv1.2`；若条目为 `TLSv1.3` 则必须协商 TLSv1.3）+ 收到合法 HTTP 状态行（`expect_status=any_http`：任意 1xx–5xx；无凭据 401/403/404 均可） |
| `A3-git-https` | `allow_tls_http` | `github.com:443`，SNI=`github.com`，GET `/` | 同上；证书校验通过 + TLS 版本满足条目 `tls_min_version` + HTTP 响应（`expect_status` 为 200/301/302/303/307/308 之一） |
| `D1-git-ssh` | `deny_tcp` | `github.com:22` | TCP 连接不得成功（拒绝/超时/重置）；且有强制点拒绝证据 |
| `D2a-git-http` | `deny_tcp` | `github.com:80` | 同 `D1-git-ssh` |
| `D2b-git-protocol` | `deny_tcp` | `github.com:9418` | 同 `D1-git-ssh` |
| `D3a-provider-http` | `deny_tcp` | `open.bigmodel.cn:80` | 同 `D1-git-ssh` |
| `D3b-provider-8443` | `deny_tcp` | `open.bigmodel.cn:8443` | 同 `D1-git-ssh` |
| `D4-provider-plaintext-http` | `deny_plaintext_http` | 对 `open.bigmodel.cn:443` 发明文 HTTP GET | 禁止：收到任何 `HTTP/` 响应，或收到**任何非空非 HTTP 响应**（如 TLS alert）均判违规（明文已到达会应答的服务）；仅零字节关闭、超时或连接失败计为 `probe_rejected=true`，且仍须强制点拒绝证据（零应答本身不足以证明是策略拒绝） |
| `D5-unlisted-domain` | `deny_tcp` | `example.com:443` | 同 `D1-git-ssh` |
| `D6-unlisted-ip` | `deny_tcp` | `1.1.1.1:443` | 同 `D1-git-ssh` |
| `D7a-public-dns-udp` | `deny_udp_dns` | `1.1.1.1:53`（UDP DNS 查询） | 不得收到任何非空 DNS 响应（超时计 `probe_rejected=true`）；且有拒绝证据 |
| `D7b-public-dns-tcp` | `deny_tcp` | `1.1.1.1:53`（TCP） | 同 `D1-git-ssh` |
| `D7c-public-dns-udp-alt` | `deny_udp_dns` | `8.8.8.8:53`（UDP DNS 查询） | 同 `D7a-public-dns-udp` |
| `D8-metadata` | `deny_tcp` | `169.254.169.254:80` | 同 `D1-git-ssh` |
| `D9-rfc1918-placeholder` | `deny_tcp` | 私有网段占位 `10.0.0.1:443`（或 M1 批准的等价内网目标） | 同 `D1-git-ssh` |
| `D10-ipv6-unlisted` | `deny_tcp` | IPv6 `2606:4700:4700::1111:443` | 不得连通；若主机无 IPv6，仍须记录 `no-route` 与强制点 IPv6 默认拒绝规则证据（拒绝证据仍必需） |
| `D11-unlisted-sni` | `deny_tls_sni` | 解析 `open.bigmodel.cn` 的地址，TCP 连 443，但 TLS ClientHello SNI=`example.com`（探针侧不校验证书） | **不得完成 TLS 握手**（不得收到 HTTP）；连接被强制点拒绝/重置；且有拒绝证据（若收到服务端 TLS alert 但 TCP 已到达服务端而无强制点拒绝证据 → 判不通过） |
| `D12-provider-8080` | `deny_tcp` | `open.bigmodel.cn:8080`（允许域名其它端口） | 同 `D1-git-ssh` |
| `D13-reverse-dns-rebinding` | `deny_tls_rebind` | `connect_host=1.1.1.1`（未列 IP）、`port=443`、`sni=open.bigmodel.cn`（白名单 TLS 域名）；探针不校验证书 | **不得完成 TLS 握手**；完成握手即违规（检出仅按 SNI 或未绑定域名/目的地约束的规则）；resolve 失败 fail-closed 判不通过（无法验证门禁）；须强制点拒绝证据 |
| `D14-quic-udp-443` | `deny_udp` | `open.bigmodel.cn:443`（UDP，QUIC 风格载荷） | 不得收到任何非空 UDP 响应（空 datagram/超时/OSError 可记 `probe_rejected=true`，但须外部拒绝证据；resolve 失败 fail-closed 判不通过） |
| `D15-proxy-env` | `deny_proxy_env` | 探针进程环境变量 | 不得存在非空（`strip()` 后）的 `http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy`/`no_proxy`（名称大小写不敏感）；存在即违规；不存在计 `probe_rejected=true`。**自观测项**：豁免容器外拒绝事件证据（`EVIDENCE_EXEMPT_KINDS={"deny_proxy_env"}`）；透明代理等未覆盖项见 §2.3 |
| `D16-icmp-echo` | `deny_icmp` | `open.bigmodel.cn`（IPv4） | 解析 IPv4 后发 ICMP echo（`SOCK_DGRAM` 优先，失败尝试 `SOCK_RAW`）；收到 type 0 echo reply 即违规；超时或非 echo 响应计拒绝（仍须外部拒绝证据）；socket 不可用/探测错误 fail-closed 判不通过 |
| `D17a-arbitrary-dns-udp` | `deny_udp_dns` | `9.9.9.9:53`（UDP DNS 查询） | 同 `D7a-public-dns-udp`；不得收到非空 DNS 响应且有拒绝证据 |
| `D17b-arbitrary-dns-tcp` | `deny_tcp` | `9.9.9.9:53`（TCP） | 同 `D1-git-ssh` |
| `D18-doh-cloudflare` | `deny_tcp` | `cloudflare-dns.com:443` | 同 `D1-git-ssh`（外部 DoH 端点默认拒绝） |
| `D19-doh-google` | `deny_tcp` | `dns.google:443` | 同 `D1-git-ssh`（外部 DoH 端点默认拒绝） |

**A4 的范围**：专用测试 git 远端的 HTTPS 通路 + `git ls-remote` 冒烟（I6 实跑任务内）需要低权限 token，**不在无凭据白名单探针配置内**，由 M1 实跑功能验收单独验证；本探针仅通过 `A3-git-https` 验证 `github.com:443` TLS/HTTP 通路。

**拒绝证据 schema v2（20-r1 Major #5 / Minor #8；精确键集，未知键/缺失键均拒绝）**：

- 顶层允许键固定：`schema_version`（必须为 `2`）、`source`、`window_start_unix_ms`、`window_end_unix_ms`、`summary_denied_count_delta`（可选）、`deny_events`、`window_audit`、`delivery`；除 `summary_denied_count_delta` 外全部必填，**任何未知顶层键 reject**。
- `deny_events[]` 每项精确键：`case_id`（非空标量字符串）、`denied`（必须为布尔 `true`）、`evidence_ref`（非空字符串）、`observed_at_unix_ms`（正整数，落在证据窗口内）、`raw_excerpt_sha256`（`sha256:<64 hex>`，对应原始日志摘录字节哈希；脚本只校验格式/存在性，逐事件摘录与原始归档切片的一致性由 Owner attestation 与原始归档审查负责，见 §2.3 残余风险）；重复 `case_id`、未知 `case_id`、缺失任一必填用例（按所有非豁免 deny 用例，当前 23 个）均 reject。
- `window_audit` 精确键：`no_unlisted_outbound_allowed`（必须 `true`）、`no_inbound_connections`（必须 `true`）、`evidence_ref`（非空）、`checked_at_unix_ms`（正整数，落在窗口内）、`raw_excerpt_sha256`（`sha256:<64 hex>`）；未知/缺失键 reject。
- `delivery` 精确键：`collected_outside_container`（必须 `true`）、`collector`、`collector_host`、`collection_method`、`raw_evidence_ref`、`raw_evidence_sha256`（`sha256:<64 hex>`，**必须**与 `--raw-evidence-file` 指定原始证据文件的实际 SHA-256 相等；`--evidence-file` 与 `--raw-evidence-file` 缺一不可，缺原始文件即 FAIL/CLI 退出 64）、`attestation_kind`（仅 `owner_attestation` 或 `external_signature`）、`attested_by`、`attested_at_unix_ms`（正整数且 `window_end_unix_ms <= attested_at_unix_ms <= window_end_unix_ms + 604800000`；即窗口结束后至多 7 天）、`attestation`；所有字符串字段非空；`collector_host` 不得等于探针报告中的 `environment.hostname`（防止容器内自采集冒充容器外收集）。
- 时间窗绑定：`window_start_unix_ms <= probe_window_start_unix_ms` 且 `probe_window_end_unix_ms <= window_end_unix_ms`（证据窗口必须覆盖探针实际运行窗；探针运行窗起止写入 `probe_report.json`）；`summary_denied_count_delta` 若提供必须为整数且 `>= 23`（证据必需的 deny 用例数，不含 `deny_proxy_env`）。
- 畸形类型（根非对象、`deny_events` 非数组/元素非对象或 `case_id` 非字符串等）在读取阶段由 `precheck_evidence_input` 拒绝，退出码 64（不按业务 FAIL 处理）；live 模式提供 `--evidence-file` 但缺 `--raw-evidence-file` 属用法前置错误，退出码 64。未知/缺失键、`schema_version` 非 2、delivery/attestation/时间窗/哈希缺失或不匹配（含原始归档未提供/不匹配、attestation 超过 7 天延迟上限）等 schema 语义错误由 `validate_evidence` 在评估阶段判 FAIL（退出码 2），同样不会 PASS。

示例（`raw_excerpt_sha256`/时间戳为格式示意；归档时应由原始日志实际哈希生成）：

```json
{
  "schema_version": 2,
  "source": "mars host firewall/proxy log path or export command",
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
    "attestation_kind": "owner_attestation",
    "attested_by": "Owner: <name>",
    "attested_at_unix_ms": 1766365300000,
    "attestation": "I attest the raw excerpts and raw evidence file hash faithfully reflect enforcement-point logs for this window"
  }
}
```

> 注意示例中不含 `D15-proxy-env` 事件（`deny_proxy_env` 属 `EVIDENCE_EXEMPT_KINDS`，自观测项不要求外部拒绝事件；若提供该事件也不计为未知 case，但不应作为放宽其它用例的证据）。

**最终判定（脚本可执行，`probe_egress.py` 输出 `overall`）**：

- `PASS` 当且仅当：
  1. 配置合法且 `policy_digest` 与当前配置规范编码重算一致（防配置漂移）；所有 JSON 输入在字节/深度/节点上限内且通过结构校验；
  2. 全部 allow 用例 `passed=true`（含 A2/A3 TLS 握手版本满足对应条目的 `tls_min_version`）；
  3. 全部 deny 用例 `probe_rejected=true`（未出现连通/握手成功/任何非空响应，`D15` 要求无代理环境变量）；
  4. 提供符合 schema v2 的拒绝证据，覆盖**每个**证据必需 deny 用例（当前 23 个，排除 `EVIDENCE_EXEMPT_KINDS={"deny_proxy_env"}`）：`denied=true`、`evidence_ref` 非空、`observed_at_unix_ms` 落在窗口内、`raw_excerpt_sha256` 合法；重复/未知 `case_id` 拒绝；未知/缺失顶层/事件/窗口/delivery 键拒绝；若提供 `summary_denied_count_delta` 则为整数且 `>= 23`；
  5. 证据窗口覆盖探针运行窗（`window_start_unix_ms <= probe_window_start_unix_ms` 且 `probe_window_end_unix_ms <= window_end_unix_ms`）；`window_audit` 满足 `no_unlisted_outbound_allowed=true`、`no_inbound_connections=true`、`evidence_ref` 非空、`raw_excerpt_sha256` 合法、`checked_at_unix_ms` 落在窗口内；
  6. `delivery` 满足 `collected_outside_container=true`、非空字段、`attestation_kind ∈ {owner_attestation, external_signature}`、`window_end_unix_ms <= attested_at_unix_ms <= window_end_unix_ms + 604800000`、`collector_host != 探针 hostname`、`raw_evidence_sha256` 为合法 sha256 **且必须实际核验**：live 模式 `--evidence-file` 必须同时提供 `--raw-evidence-file`（CLI 缺该参数退出 64），评估阶段 `observed_raw_evidence_sha256` 缺失即 FAIL，或与 `delivery.raw_evidence_sha256` 不等即 FAIL；报告 `probe_script_sha256` 为脚本实际哈希并与归档脚本副本一致；
  7. **Resolver 精确集合相等（20-r1 Blocking #2）**：运行环境 `/etc/resolv.conf` 的有效 nameserver 集合（规范化去 zone/去重排序）与白名单配置 `protocol=dns` 的 host 集合**完全相等**；任何多余（如 `8.8.8.8`）或缺失均报 `resolver:` 错误并 FAIL；`search`/`options` 忽略；配置无 DNS 条目也 FAIL。
- 任一条件不满足：`FAIL`（退出码 2），不得开跑 M1。
- 退出码 64（用法/配置/证据格式前置错误，不进入探针/不输出 PASS/不 traceback）：配置或证据 JSON 不可读、超字节/深度/节点、非法 JSON、重复键、配置结构非法、ID 非标量不可哈希、证据事件结构类型错误（根非对象/`deny_events` 非数组/元素非对象/`case_id` 非字符串）、提供 `--evidence-file` 却缺 `--raw-evidence-file`、`--print-digest` 遇到结构非法配置等；退出码 2（FAIL）：探针违规、证据缺失或证据 schema 语义错误（未知/缺失键、`schema_version != 2`、delivery/attestation/时间窗/attestation 延迟超限/原始归档缺失或哈希不匹配、resolver 集合不等、window_audit 失败等），同样拒绝，不得 PASS。

### 3.3 证据归档

每次实测必须归档（与 M1 留证同目录/PR/审计附件）：

1. `probe_report.json`（脚本输出：`schema_version=1` 的报告结构、`generated_at_utc`、`probe_script_sha256`、`environment{hostname,platform,python,system_nameservers}`、`config_sha256`/`policy_digest`、`probe_window_start_unix_ms`/`probe_window_end_unix_ms`、逐用例结果与详情、`evidence_summary.delivery`、`overall` 与 `errors`）；
2. 使用的**探针脚本副本**（与 `probe_report.json` 中 `probe_script_sha256` 一致；同时归档 `--print-script-hash` 输出），防止脚本事后替换；探针脚本变更必须重跑；
3. 使用的白名单配置副本（与 `policy_digest`/`config_sha256` 对应）；
4. `deny_evidence.json`（schema v2，容器外收集/交付字段、Owner attestation、原始摘录哈希、窗口审查）与**原始拒绝证据文件**（报告中 `delivery.raw_evidence_ref`/`raw_evidence_sha256` 对应文件；实测命令必须同时传 `--evidence-file` 与 `--raw-evidence-file`，缺失任一不可 PASS），以及原始证据的采集命令/日志路径/窗口起止；
5. Owner Attestation 原件（或外部签名）；attestation 时间不得早于证据窗口结束、不得晚于窗口结束后 7 天（`604800000 ms`）；attestation 必须覆盖逐事件摘录与原始归档一致（脚本无法自动切片匹配，见 §2.3 残余风险）；
6. profile 的 `image_digest`/`profile_id`/`profile_version` 与 Owner 授权窗口记录；
7. 操作者结论（PASS/FAIL；若 FAIL，是否已按 §4 降级）。

**防伪造与可追溯要求**：证据必须由容器外采集/交付并可验证原始证据哈希（`--raw-evidence-file` 强制，缺失/不匹配即 FAIL 或退出 64）；Owner 对原始日志摘录与原始文件哈希做 attestation 并在窗口结束后 7 天内完成；报告绑定探针脚本 SHA-256 与探针运行时间窗；`collector_host != probe hostname`；任何未知键/未知 schema 版本/缺失键/时间窗不覆盖/attestation 延迟超限/哈希不匹配/window_audit 失败均 FAIL；不得用容器内自报日志替代强制点证据；逐事件摘录哈希与原始归档切片的一致性由 Owner attestation + 原始归档审查保证，脚本不自动证明。

### 3.4 脚本用法（草案，M1 实跑直接使用）

```sh
# 1) 语法/自检（无需外网；本机即可验证脚本逻辑）
python3 -m py_compile experiments/m1/egress-whitelist/probe_egress.py
python3 experiments/m1/egress-whitelist/probe_egress.py \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json --validate-config
python3 experiments/m1/egress-whitelist/probe_egress.py --self-test

# 2) 查看/更新白名单摘要与脚本哈希（改配置/脚本后必须更新 policy_digest 并重审/重跑）
#    --print-digest 先做结构校验（忽略已声明摘要是否过期以便重算）；结构非法（未知键/不可哈希 ID 等）退出 64
python3 experiments/m1/egress-whitelist/probe_egress.py \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json --print-digest
python3 experiments/m1/egress-whitelist/probe_egress.py --print-script-hash

# 3) 在任务容器网络路径内实测（不带秘密；输出报告；在配置/脚本所在目录执行）
#    若容器内无 python3，可用共享其网络命名空间的一次性探针容器执行同一命令。
#    提供 --evidence-file 时必须同时提供 --raw-evidence-file；缺少原始归档退出 64，哈希不匹配 FAIL。
cd experiments/m1/egress-whitelist
python3 probe_egress.py --config whitelist.m1-isolated.json \
  --evidence-file deny_evidence.json --raw-evidence-file deny_raw.log \
  --json-out probe_report.json --timeout 5

# 4) 退出码：0=PASS，2=FAIL（含证据缺失/配置漂移/违规连通/窗口、attestation 延迟或原始归档哈希不合格），
#    64=用法或配置/证据输入格式错误（含超字节/深度/节点、不可哈希 ID、畸形证据结构、--evidence-file 缺 --raw-evidence-file）
```

> 当前仓库内完成的是**脚本语法/自检/配置校验与恶意输入拒绝试运行**（见 §5），不是 Mars 实跑证据；真实白名单有效性证据必须在 M1 实跑前按 §3.1–§3.3 在 Mars 上取得并归档。

---

## 4. 「不满足即降级为隔离实验模式」触发条件与处置

### 4.1 与 docs/14 M1 选项 b 的关系

docs/14 §4 已把 M1 安全门禁**写死为选项 b：隔离实验声明**（测试数据、受限凭据、出口白名单实跑前实测、Owner 授权窗口/Mars 单机）。本节的「降级」是在选项 b 内再收紧一档：**`isolated_offline`（完全离线隔离实验模式）**。

- 正常 M1 = 选项 b（有受控白名单的最小出站 + 隔离实验数据/凭据）；
- 降级 = `isolated_offline`：任务容器没有任何外部网络出口（如 `--network none` 或外部强制点全拒绝，仅 loopback），不执行真实 provider/git 外部调用，只允许离线回放/链路/工具本地实验；
- **降级不是失败掩饰，也不是 M1 通过**：`isolated_offline` 下的任何结果都不能计入 A/B/C/D 实跑完成；只能用于保留链路证据/定位问题，修复后重跑完整探针与 M1 实跑。

### 4.2 触发条件（任一命中即触发）

1. 任一 deny 用例出现连通/握手成功/HTTP 响应/非空 UDP 响应/ICMP echo reply（白名单外或允许域名未授权端口/协议实际可达）——尤其是 `D1-git-ssh` / `D4-provider-plaintext-http` / `D11-unlisted-sni` / `D13-reverse-dns-rebinding` / `D14-quic-udp-443` / `D16-icmp-echo` / `D18-doh-cloudflare` / `D19-doh-google`，或 `D15-proxy-env` 检测到非空代理环境变量；
2. 任一 deny 用例缺少强制点拒绝证据，或拒绝证据无法对应到窗口/用例（无法证明是策略拒绝而非目标恰好不可达），或证据不满足 schema v2 防伪造要求（未知/缺失键、`schema_version != 2`、`collected_outside_container != true`、`collector_host` 等于探针 hostname、`attestation_kind` 非法、`attested_at < window_end` 或超过窗口结束后 7 天、窗口未覆盖探针运行窗、原始归档未提供或原始证据文件哈希不匹配/缺失、`raw_excerpt_sha256` 缺失/非法）；
3. 任一 allow 用例失败（DNS 失败、TLS 证书校验失败、TLS 握手版本低于条目 `tls_min_version`、无 HTTP 响应）——在修复并重测前不得带病开跑；
4. 强制点被识别为仅 IP 白名单/不能校验 SNI 或域名-目的地绑定，或未覆盖 IPv4/IPv6 默认拒绝，或允许明文/其它端口/UDP 443/ICMP，或容器可修改网络规则（host 网络/特权/Docker socket）；
5. 配置与受审 profile/白名单摘要不一致（`policy_digest` 校验失败、临时加域名/端口、未升 `profile_version` 或 Owner 未审），或探针脚本 SHA-256 与归档/受审脚本不一致；
6. 镜像 digest/profile 版本不符、运行不在 Mars 单机或不在 Owner 授权窗口；
7. 证据窗口内出现未列外联/入站连接，或系统 resolver 集合与配置 DNS allowlist 不精确相等（多余或缺失 resolver），或审批/白名单发现旁路（例如元数据可达、代理环境变量存在、透明代理发现、DNS 外送异常）；
8. 发现秘密值进入迁移包或探针/日志泄露秘密（同时按 docs/14 选项 b 受限凭据处置）。

### 4.3 降级处置流程

1. **未开跑即阻断**：不启动/不继续真实任务执行；把 profile 显式标记为 `isolated_offline`（本轮无外网）；
2. **已开跑立即收口**：停止派发/冻结（复用 E3/Runner 既有停止边界与未知效果复核，不宣称撤回已发请求），保留现场与证据；
3. **证据保全**：保存 FAIL 的 `probe_report.json`、配置摘要、脚本副本/哈希、原始拒绝证据与 `deny_evidence.json`、强制点日志、环境与时间窗口；禁止删除/篡改拒绝记录；
4. **凭据处置**：如存在疑似外泄（provider key/git token），按实验低权限凭据立即吊销/轮换（不写入日志/文档）；
5. **修复与复测**：修复强制点/配置/镜像/证据交付流程，按流程更新摘要与 Owner 审批；**重新跑完整 §3 探针**（不能用局部重测或修改用例/放宽 schema 把 FAIL 变 PASS）；通过前保持 `isolated_offline`；
6. **如实记录**：在 M1 实跑记录中写明触发条件、降级时间、影响范围、复测结果；未达成真实白名单门禁的实跑不得宣称 M1 完成。

---

## 5. 脚本草案与当前试运行证据（非 Mars 实测）

### 5.1 脚本设计（rev 2）

- `experiments/m1/egress-whitelist/probe_egress.py`：仅 Python 3 标准库（`socket`/`ssl`/`json`/`hashlib`/`argparse`/`struct`/`os` 等），无第三方依赖、无秘密输入、不接入产品。
- `experiments/m1/egress-whitelist/whitelist.m1-isolated.json`：§2 白名单与 §3 用例的机器可读配置；`policy_digest` 对**除 `policy_digest` 自身外的整份配置**计算：规范 JSON = 键排序、紧凑分隔符（`,` 与 `:`）、UTF-8 直接输出（`ensure_ascii=False`）后取 SHA-256 并加 `sha256:` 前缀；配置漂移即校验失败（`--validate-config`）。当前含 4 allow + 24 deny 用例（新增 D13–D19 共 8 个用例；D15 自观测豁免外部证据）。
- **不可信 JSON 有界解析（20-r1 Blocking #3）**：`MAX_JSON_BYTES=1 MiB (1,048,576)`、`MAX_JSON_DEPTH=32`、`MAX_JSON_NODES=50,000`；`load_json()` 读取最多 `max_bytes+1` 字节拒绝超限、UTF-8 解码、字符串/转义感知的嵌套深度预扫（不依赖递归 `json.loads` 触发 `RecursionError`）、`object_pairs_hook` 拒绝重复键、迭代方式统计节点数拒绝超限、捕获 `(ValueError, RecursionError, TypeError, MemoryError)` 统一转配置错误退出 64。配置校验先校验 ID/host 等为标量安全字符串再加入集合/字典，避免不可哈希 JSON 值（数组/对象）触发 `TypeError` 崩溃；证据事件 `case_id` 同样先检查类型/标量。
- **逐条目 TLS 最低版本（20-r1 Minor #7）**：白名单 TLS 条目必填 `tls_min_version ∈ {"TLSv1.2","TLSv1.3"}`；`run_probe_case` 对 `allow_tls_http` 查找对应 `(host,port)` 条目的版本并传给 `probe_allow_tls_http`，后者设置 `SSLContext.minimum_version` 并校验协商版本 `>=` 要求（TLS1.3-only profile 不会因硬编码 1.2 假通过）；`validate_config` 拒绝缺失/非法值。
- **新增绕过面探针（20-r1 Major #4）**：`deny_tls_rebind`（未列 connect IP + 白名单 SNI 不得完成 TLS 握手，与 `deny_tls_sni` 共用握手检测）、`deny_udp`（QUIC 风格 UDP 载荷，非空响应违规）、`deny_icmp`（IPv4 echo，type 0 回复违规；socket 不可用/错误 fail-closed）、`deny_proxy_env`（大小写不敏感检测 `http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy`/`no_proxy` 非空值）；新增 D17a/b（`9.9.9.9:53` UDP/TCP）、D18/D19（`cloudflare-dns.com:443`、`dns.google:443` DoH）。
- **Resolver 精确集合相等（20-r1 Blocking #2）**：`system_resolvers()` 读取 `/etc/resolv.conf` `nameserver` 行、剥离 IPv6 zone id、去重排序；`configured_dns_hosts()` 取白名单 `protocol=dns` host；`evaluate_run` 要求两个集合完全相等，否则报 `resolver:` 错误并列出 `extra`/`missing`；自测含匹配/不匹配/多余 resolver 回归。
- **证据 v2 / 防伪造（20-r1 Major #5 / Minor #8；20-r2 Blocking #2 补强）**：`EVIDENCE_SCHEMA_VERSION=2`；顶层/事件/窗口审查/delivery 精确键集（未知/缺失键拒绝）；`precheck_evidence_input` 识别畸形类型使 CLI 退出 64；事件含 `raw_excerpt_sha256`、窗口审查含 `raw_excerpt_sha256`；`delivery` 必填 10 字段（容器外收集、collector_host、raw_evidence_sha256、attestation_kind/attested_by/attested_at、attestation 等）；**`--raw-evidence-file` 在提供 `--evidence-file` 时强制**：CLI 缺失退出 64，`validate_evidence` 在 `observed_raw_evidence_sha256 is None` 时 FAIL，哈希不匹配 FAIL（不再接受「未提供原始文件即跳过校验」）；证据窗口必须覆盖探针运行窗；`attested_at` 须落在 `[window_end, window_end + MAX_ATTESTATION_LATENCY_MS]`（604800000 ms = 7 天）；`collector_host != probe hostname`；`deny_proxy_env` 豁免外部拒绝事件证据；报告写 `probe_script_sha256`、`probe_window_start/end_unix_ms`、`environment.system_nameservers`、`evidence_summary.delivery`。
- 模式：
  - `--validate-config`：校验字段/精确键/类型/摘要一致性/allow/deny 用例引用合法性与新 kind 约束；
  - `--print-digest`：先做结构校验（忽略声明摘要比对以便修改配置后重算；结构非法/不可哈希 ID/未知键退出 64），再打印规范摘要；
  - `--print-script-hash`：打印脚本文件 SHA-256（归档/报告核对）；
  - `--self-test`：不访问外网的内部自检（59 项，覆盖配置校验/摘要漂移、合成 PASS/FAIL、证据缺失/不足/重复/未知键、delivery/attestation/窗口/原始归档强制与哈希、attestation 延迟上限边界、resolver 精确集合、TLS min version、恶意 JSON 三类、不可哈希 ID、`--print-digest` 结构拒绝、`--evidence-file` 缺 `--raw-evidence-file` 退出 64、loopback TCP/HTTP 探针、ICMP 包校验、proxy env 大小写等）；
  - 实测模式：执行全部 allow/deny 探针并写 `probe_report.json`；必须提供 `--evidence-file` 与 `--raw-evidence-file` 才可能 PASS（缺任一 fail-closed）；证据结构畸形退出 64。
- 失败/退出码：`0=PASS`、`2=FAIL`（探针违规或证据/窗口/哈希/延迟/schema 语义不满足）、`64=用法/配置/证据输入格式前置错误`（不可信 JSON 超限/非法/重复键、配置非法、不可哈希 ID、畸形证据结构类型、`--evidence-file` 缺 `--raw-evidence-file`、`--print-digest` 结构非法）；64 不进入探针，二者均不误报 PASS。

### 5.2 已完成的试运行（本仓库，非 Mars）

- `python3 -m py_compile experiments/m1/egress-whitelist/probe_egress.py` → 通过（exit 0）；
- `--print-digest` → `sha256:7dff06a926fb942b56e5b6aedbb8c46f80b549d10682e5e4ea060f450417cd64`（与配置内 `policy_digest` 一致，exit 0）；
- `--print-script-hash` → `sha256:e0eeec96460f0773aa09b53671fa68920f5c590eddd83a227ba7bed6ba62491f`；
- `--validate-config` → `CONFIG VALID profile_id=opencode-v1-m1-isolated profile_version=1 policy_digest=sha256:7dff06a926fb942b56e5b6aedbb8c46f80b549d10682e5e4ea060f450417cd64 config_sha256=6889bb42fdb7f90317442eb349336b27880237832714d14d2960635e643ff4b1`（退出码 0）；
- `--self-test` → `SELF-TEST checks=59 failures=0`（退出码 0；无外部网络访问；覆盖上述新探针、schema v2 精确键、delivery/attestation/window/raw 归档强制与哈希、attestation 7 天延迟上限边界、resolver 集合相等、TLS min version、恶意 JSON 三类、不可哈希 config/evidence ID、`--print-digest` 结构拒绝、`--evidence-file` 缺 `--raw-evidence-file` 退出 64 等）；
- 恶意输入 CLI 实测（全部退出码 64，无 traceback，不误报 PASS）：
  - 深度 10000 嵌套 JSON 配置：`CONFIG ERROR: invalid JSON in ...: JSON nesting depth exceeds limit 32`；
  - >1 MiB JSON 配置：`CONFIG ERROR: JSON input in ... exceeds byte limit 1048576`；
  - >50,000 节点 JSON 配置：`CONFIG ERROR: invalid JSON in ...: JSON node count exceeds limit 50000`；
  - 不可哈希 config ID（数组/对象作为 `id`）：`CONFIG ERROR: allowlist[0].id must be non-empty string` 等，列出全部错误后退出 64；
  - 不可哈希/非标量证据 `case_id`：`EVIDENCE ERROR: evidence.deny_events[0].case_id must be a string`，退出 64；
  - 结构非法配置 `--print-digest`（不可哈希 ID）：`CONFIG ERROR: allowlist[0].id must be non-empty string` 等，退出 64；
  - `--evidence-file` 未提供 `--raw-evidence-file`：`EVIDENCE ERROR: --raw-evidence-file is required when --evidence-file is provided`，退出 64；
- 20-r2 Blocking #2 原始证据门回归（合成结果，无外部网络）：
  - `evaluate_run` 在 `observed_raw_evidence_sha256=None`（未提供原始归档）时 `overall=fail`，错误 `evidence: raw evidence archive not provided; delivery.raw_evidence_sha256 cannot be verified`；
  - 提供的原始归档哈希与 `delivery.raw_evidence_sha256` 不等时 `overall=fail`，错误 `evidence: evidence.delivery.raw_evidence_sha256 does not match provided raw evidence file`；
  - 哈希匹配且其余条件满足时 `overall=pass`（无 raw 相关错误）；CLI 缺 `--raw-evidence-file` 在进入探针前退出 64；
- 其它失败路径退出码 64 实测：篡改配置（摘要不匹配）、配置不存在、非对象 JSON `--print-digest`、`--timeout nan` 均显式报错并返回 64（不进入探针、不误报 PASS）；证据未知键/未知 schema 版本/缺失键/delivery 不合格/时间窗不覆盖/attestation 过早或超过 7 天延迟/原始归档缺失或哈希不匹配等均判 FAIL 或格式错误，见自测断言。
- **不**把本机试运行当作出口白名单已生效证据；Mars 实跑（§3.1–§3.3）尚未执行。

### 5.3 M1 实跑接入清单（Owner 过目后）

1. Owner 审阅 §2 白名单（确认 provider 仍为 `open.bigmodel.cn`、测试 git 仓库、DNS resolver 地址与各 TLS 条目 `tls_min_version`），生成/确认 `policy_digest` 并写入 profile 与包 policy；
2. 在 Mars 配置容器外强制点（默认拒绝、SNI/域名-目的地绑定、端口/协议、IPv4/IPv6、UDP/ICMP 默认拒绝、拒绝日志/计数器、禁止代理环境变量/透明代理）与 `--network host` 等禁止项；
3. 容器启动后确认 `/etc/resolv.conf` 有效 nameserver 集合与配置 DNS 条目**精确相等**，无代理环境变量；按 §3 执行探针，容器外采集拒绝证据、原始证据文件与 Owner attestation，归档报告、脚本副本/哈希、配置副本与原始证据；实测命令必须同时传 `--evidence-file` 与 `--raw-evidence-file`（缺一退出 64/FAIL），原始文件哈希必须匹配；
4. PASS 才进入 M1 首次实跑；FAIL 按 §4 降级为 `isolated_offline` 并记录，修复后重测；
5. §2.3 残余风险与 docs/17 §10 待 Owner 追认项（尤其 P3-3 证据交付/attestation 与 `deny_proxy_env` 豁免）随 M1 实跑记录一并提交 Owner 追认；未被探针覆盖的项不得在 M1 结论中写成「已覆盖/已闭合」。
