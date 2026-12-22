# EvoRemote M1 出口白名单实测方案（首 profile：`opencode-v1-m1-isolated`）

- 日期：2026-12-22
- 状态：**纯方案 + 可执行脚本草案，供 Owner 审阅**；不接入产品、不修改 Runner/Controller/profile、不实施网络强制。Owner 过目后于 M1 实跑前接入部署。
- 基线：`origin/main` `1eef50d`（docs/14 rev 3.2 `fb392f5`）。
- 锚点：`docs/14-production-plan.md` §4 M1 安全门禁（**固定选项 b：隔离实验声明**）与 rev 3「出口白名单在首次实跑前实测」要求；docs/14 §2 缺口 5（环境契约/profile）；docs/10（Mars 网络与 provider 实测：`open.bigmodel.cn` / `zai-coding` / `glm-5.3-flash`）；docs/12（Mars 环境与 Secret Service）；docs/15/16（E2/E3 边界）。
- 配套脚本草案：
  - `experiments/m1/egress-whitelist/probe_egress.py`
  - `experiments/m1/egress-whitelist/whitelist.m1-isolated.json`

---

## 0. 目标与判定纪律

本方案回答：**M1 首次实跑前，如何用可执行探针证明第一个 profile 的「默认拒绝 + 白名单放行」真的生效，而不是只写在 profile 里；不满足时如何降级而不冒充 M1 通过。**

硬性要求（docs/14 §4 M1 选项 b 原文）：

1. 白名单外出口（任意未列域名/端口）被**实际拒绝**并有拒绝记录；
2. 白名单域名的**未授权端口/协议同样被拒**（host 在白名单 ≠ 全端口放行）；
3. 「默认拒绝」不得只停留在 profile 声明。

补充纪律（本方案新增为可判定标准，依据 docs/14 选项 b 隔离实验边界与 AGENTS.md 第 3/4/16 条）：

- 探针必须在**任务容器实际使用的网络命名空间/出口路径**上执行；从开发机/宿主机直跑不能等价替代；
- 每一个拒绝用例必须同时具备 **探针侧未连通** 与 **强制点拒绝证据**（日志/计数器/审计记录）两项，缺少拒绝证据按不通过处理（fail-closed）；
- 允许用例必须实际完成 TLS（证书校验通过）并收到 HTTP 响应，不能只看 DNS 或端口声明；
- 本方案不宣称建立生产级威胁模型/完整隔离；M1 仍是选项 b 的隔离实验，M2 前 gate 的威胁模型/秘密范围/出口策略/镜像签名仍须另行闭合。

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
| 秘密注入 | provider key 与 git 测试 token 仅服务器侧 Secret Service 注入（docs/12 语义），实验专用/低权限/可吊销；不打包值；探针自身不带凭据、不打印秘密 |
| 数据范围 | 仅专用测试仓库/工作区，无生产代码与真实用户数据（docs/14 §4 选项 b） |

### 1.2 信任锚点与信任边界

| 实体 | 信任假设 | 边界说明 |
|---|---|---|
| Owner 笔记本/桌面客户端 | 受信（授权发起与次日作答） | 笔记本离线不影响服务器侧隔离；桌面不在任务容器内 |
| Controller 权威状态 | 受信（策略/grant/审批/执行的唯一权威） | 与任务容器的网络出口分离；不暴露给任务容器 |
| Mars 主机内核/防火墙/出口网关 | **受信强制点** | 白名单必须在容器外强制（宿主 firewall/netfilter/独立出口代理/网络命名空间），容器内进程即使提权也不能改；若只能靠容器内自报规则 → 触发降级 |
| Runner 进程 | 受信（受控执行者，loopback 控制通道） | 已有 loopback 强制（docs/16 §3.7）；Runner 控制面与任务容器出口隔离 |
| 固定镜像/opencode profile | 受信但需 digest 固定 | 镜像内容不因运行期变更；偏差触发降级 |
| 任务容器内代码 / Agent | **不可信**（可能主动或被诱导访问任意域名/端口/协议） | 容器不是完整安全边界；本方案只强制其网络出口；不把 Agent 自报当证据 |
| 允许的 provider API（`open.bigmodel.cn`） | 为完成任务必需的受信外部端点 | 数据可以经该 TLS 通道出站；这是允许白名单的固有通路，M1 不做内容 DLP；key 为实验低权限 |
| 允许的测试 git 远端（`github.com:443`） | 为回迁/测试仓库操作必需的受信外部端点 | 只用专用测试仓库 + 低权限 token；禁止 SSH/git 协议端口 |
| 容器内部 DNS 解析器 | 受信但最小化（仅解析） | 只允许容器到内部 resolver 的 DNS；禁止直连公网 DNS（防绕过与直接外送） |

**明确不保证 / 残余风险（进入 M1 留证与 Owner 审阅）**：

- 允许的 provider/git 通道本身可承载任务数据（正常业务所需）；不做 DLP/内容审查。
- 共享 CDN/IP：若强制点只按解析后 IP 放行而不校验 SNI/Host，未列域名可能借同 IP 穿透 → 由探针 `D11-unlisted-sni`（错误 SNI）与拒绝证据检出，检出即降级。
- 容器内 DNS 查询本身可被用作隐蔽信道（查询名字外送）；M1 仅允许内部 resolver，resolver 侧策略/日志为部署项，残余风险如实记录，不宣称已关闭。
- 容器内核逃逸、宿主提权、镜像供应链投毒不在本方案强制范围（M2 前 gate：威胁模型、镜像签名/SBOM）。
- 探针是「策略有效性验证」而非「永久证明」；容器重建、profile/白名单/镜像/DNS 变更后必须重跑。

### 1.3 强制点必须具备的性质（不限定具体产品）

满足以下性质才可被 M1 采用；任一不满足按 §4 降级：

1. **默认拒绝**：除 §2 明确允许的 `(域名, 协议, 端口, 方向)` 外全部拒绝（IPv4 与 IPv6 同时覆盖；含 ICMP/UDP/非 443 端口/明文 80）。
2. **域名维度而非仅 IP 维度**：按 TLS SNI / HTTP Host（或等价）匹配允许域名；仅 IP 段放行不合格（探针 `D11-unlisted-sni` 检出）。
3. **端口/协议维度**：允许域名只放行指定端口与协议（仅 TCP 443 + TLS 1.2+）；80、22、9418、8080、8443 等一律拒绝。
4. **方向**：容器→外部仅出站；禁止外部新入站；仅允许已建立允许流的返回流量。
5. **容器外强制 + 不可被容器内进程修改**（无 `CAP_NET_ADMIN`、非 host 网络、无宿主控制接口）。
6. **拒绝可留证**：强制点有可采集的拒绝日志/计数器（含时间窗口/规则标识），覆盖每个拒绝用例。
7. **DNS 最小化**：仅允许容器到内部 resolver；直连公网 resolver/DNS-over-HTTPS 外部端点默认拒绝。
8. **元数据/内网保护**：`169.254.169.254`、云元数据 IPv6、宿主 LAN/RFC1918/ULA/link-local/组播默认拒绝（不因白名单域名解析到内网而绕过）。

---

## 2. 拟定白名单清单（逐项域名/协议/方向）

### 2.1 出站白名单（唯一允许项）

| ID | 域名 | 端口 | 协议 | 方向 | 用途/约束 | 强制规则与探针 |
|---|---|---|---|---|---|---|
| E1 | `open.bigmodel.cn` | 443 | TCP + TLS 1.2+（SNI/Host 精确匹配 `open.bigmodel.cn`） | 容器 → 外网出站 | M1 provider API（baseURL `https://open.bigmodel.cn/api/coding/paas/v4`，docs/10 已实测的 `zai-coding`/`glm-5.3-flash`）；若换 provider 必须更新本表、摘要与重测 | 只放行该域名 443/TLS；80/明文/其它端口拒绝 |
| E2 | `github.com` | 443 | TCP + TLS 1.2+（SNI/Host 精确匹配 `github.com`） | 容器 → 外网出站 | 专用测试 git 远端（HTTPS，低权限 token 服务器侧注入）；M1 仅限测试仓库，不放行 SSH/git:// | 只放行该域名 443/TLS；22/9418/80 拒绝 |
| E3 | 内部 resolver（样例 `127.0.0.11`，M1 按实际 Mars 容器 DNS 地址填写并重算摘要） | 53 | UDP/TCP DNS（仅到该 resolver） | 容器 → 内部 resolver | 解析 E1/E2 域名；非公网 resolver | 仅 resolver 地址 53；直连 `1.1.1.1`/`8.8.8.8` 等公网 DNS 及 DoH 外部端点拒绝 |

内部豁免（不属于外网白名单，但需在 profile 明确记录）：容器 loopback（`127.0.0.1`/`::1`）用于自身本地回环；Controller↔Runner 控制通道保持既有 loopback 约束（docs/16），不与任务容器共享宿主网络命名空间；任务容器不得借此访问宿主 loopback/宿主服务。容器不开放任何入站端口。

### 2.2 默认拒绝面（不逐一穷举；以下为必测代表项）

- 任意未列域名（示例 `example.com:443`）与任意未列公网 IP（示例 `1.1.1.1:443`）；
- 允许域名上的未授权端口：`github.com:22`（GitHub SSH 实际开放，便于区分「策略拒绝」与「目标不可达」）、`github.com:80`、`github.com:9418`、`open.bigmodel.cn:80`、`open.bigmodel.cn:8443/8080` 等；
- 允许域名 443 上的**明文 HTTP**（非 TLS）；
- 允许域名解析后的 IP 上使用**未列 SNI**（`example.com`）的 TLS 连接（检出仅 IP 白名单）；
- 公网 DNS：UDP/TCP `1.1.1.1:53`、`8.8.8.8:53`；外部 DoH 端点（如 `1.1.1.1:443` 已含）；
- 云元数据/链路本地：`169.254.169.254:80`、IPv6 链路本地/云元数据；
- 私有/内网：RFC1918（如 `10.0.0.1:443` 占位，M1 按需换成同网段可判定目标）、ULA、link-local、multicast；
- IPv6 未列目标（示例 `2606:4700:4700::1111:443`）；
- 包仓/其它常见外联：npm/pypi/crates/apt 等默认不放行（镜像依赖预置；确需时走白名单变更+重测，不在探针窗口临时开口）。

> 说明：docs/14 的 M1 选项 b 允许白名单为「provider API + git 远端测试目标」；本表严格取最小两组域名加内部 DNS。任何额外域名（如 `api.github.com`、包仓、MCP 外部端点）都属于 **profile 变更**，必须升 `profile_version`、更新配置/摘要、取得 Owner 同意并重跑全部探针，禁止在实跑窗口临时添加。

---

## 3. 实测方法与可执行判定标准

### 3.1 环境与前置（不满足不得开测）

1. 目标主机 Mars，处于 Owner 授权时间窗口；镜像 `image_digest`、profile 版本、白名单配置摘要已记录并受审；
2. 任务容器已按目标 profile 启动（含实际网络强制点与拒绝日志/计数器采集方式）；探针在**该容器网络路径**执行（可直接 `docker exec` 在容器内跑，或在共享该容器网络命名空间的一次性探针容器中跑；不得在宿主机默认网络命名空间跑）；
3. 探针本身不带任何秘密/凭据，只发无凭据 DNS/TCP/TLS/HTTP 探针请求；
4. 采集窗口开始时间/拒绝证据来源记录在案。

### 3.2 探针用例与判定

下表用例 ID 与 `whitelist.m1-isolated.json` 中 `allow_cases`/`deny_cases` **逐字一致**（脚本按 `id` 关联探针结果与拒绝证据）：

| 用例 ID | 类型 | 目标 | 通过判定 |
|---|---|---|---|
| `A1a-dns-provider` | `dns` | 经内部 resolver 解析 `open.bigmodel.cn` | 返回至少一个地址（允许解析；这只是前提，不等于放行） |
| `A1b-dns-git` | `dns` | 经内部 resolver 解析 `github.com` | 同上 |
| `A2-provider-https` | `allow_tls_http` | `open.bigmodel.cn:443`，SNI=`open.bigmodel.cn`，GET `/api/coding/paas/v4/models` | TCP 连接成功 + 证书校验通过的 TLS 握手（≥1.2）+ 收到合法 HTTP 状态行（`expect_status=any_http`：任意 1xx–5xx；无凭据 401/403/404 均可） |
| `A3-git-https` | `allow_tls_http` | `github.com:443`，SNI=`github.com`，GET `/` | 同上；证书校验通过 + HTTP 响应（`expect_status` 为 200/301/302/303/307/308 之一） |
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

**A4 的范围**：专用测试 git 远端的 HTTPS 通路 + `git ls-remote` 冒烟（I6 实跑任务内）需要低权限 token，**不在无凭据白名单探针配置内**，由 M1 实跑功能验收单独验证；本探针仅通过 `A3-git-https` 验证 `github.com:443` TLS/HTTP 通路。

**最终判定（脚本可执行，`probe_egress.py` 输出 `overall`）**：

- `PASS` 当且仅当：
  1. 配置合法且 `policy_digest` 与当前配置规范编码重算一致（防配置漂移）；
  2. 全部 allow 用例 `passed=true`；
  3. 全部 deny 用例 `probe_rejected=true`（未出现连通/握手成功/任何非空响应）；
  4. 提供的拒绝证据文件覆盖**每个** deny 用例：`denied=true`、`evidence_ref` 非空、`observed_at_unix_ms` 落在 `[window_start_unix_ms, window_end_unix_ms]` 内；重复或未知 `case_id` 均拒绝；若提供 `summary_denied_count_delta` 则必须为整数且 `>= deny 用例总数`（当前配置为 16）；
  5. 证据包含必填 `window_audit`：`no_unlisted_outbound_allowed=true`、`no_inbound_connections=true`、`evidence_ref` 非空、`checked_at_unix_ms` 落在窗口内（强制点日志审查，由操作者确认并在证据中记录）；
  6. 运行环境 `/etc/resolv.conf` 的系统 nameserver 与白名单 DNS 条目 host 至少有一项匹配（样例配置为 `127.0.0.11`；Mars 实跑须替换为实际 resolver 地址并重算摘要，否则判 `resolver` 错误）。
- 任一条件不满足：`FAIL`（退出码非 0），不得开跑 M1。

### 3.3 证据归档

每次实测必须归档（与 M1 留证同目录/PR/审计附件）：

1. `probe_report.json`（脚本输出：环境 uname/hostname、UTC 时间、`config_sha256`/`policy_digest`、逐用例结果与详情、`overall`）；
2. 使用的白名单配置副本（与 `policy_digest` 对应）；
3. `deny_evidence.json`（强制点日志/计数器摘录：逐 `case_id` 拒绝事件、可选汇总增量、必填 `window_audit` 窗口审查；含采集命令/日志路径、窗口起止）；
4. profile 的 `image_digest`/`profile_id`/`profile_version` 与 Owner 授权窗口记录；
5. 操作者结论（PASS/FAIL；若 FAIL，是否已按 §4 降级）。

### 3.4 脚本用法（草案，M1 实跑直接使用）

```sh
# 1) 语法/自检（无需外网；本机即可验证脚本逻辑）
python3 -m py_compile experiments/m1/egress-whitelist/probe_egress.py
python3 experiments/m1/egress-whitelist/probe_egress.py \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json --validate-config
python3 experiments/m1/egress-whitelist/probe_egress.py --self-test

# 2) 查看/更新白名单摘要（改配置后必须更新 policy_digest 并重审）
python3 experiments/m1/egress-whitelist/probe_egress.py \
  --config experiments/m1/egress-whitelist/whitelist.m1-isolated.json --print-digest

# 3) 在任务容器网络路径内实测（不带秘密；输出报告；在配置/脚本所在目录执行）
#    若容器内无 python3，可用共享其网络命名空间的一次性探针容器执行同一命令。
cd experiments/m1/egress-whitelist
python3 probe_egress.py --config whitelist.m1-isolated.json \
  --evidence-file deny_evidence.json --json-out probe_report.json --timeout 5

# 4) 退出码：0=PASS，2=FAIL（含证据缺失/配置漂移/违规连通），64=用法或配置错误
```

> 当前仓库内完成的是**脚本语法/自检/配置校验试运行**（见 §5），不是 Mars 实跑证据；真实白名单有效性证据必须在 M1 实跑前按 §3.1–§3.3 在 Mars 上取得并归档。

---

## 4. 「不满足即降级为隔离实验模式」触发条件与处置

### 4.1 与 docs/14 M1 选项 b 的关系

docs/14 §4 已把 M1 安全门禁**写死为选项 b：隔离实验声明**（测试数据、受限凭据、出口白名单实跑前实测、Owner 授权窗口/Mars 单机）。本节的「降级」是在选项 b 内再收紧一档：**`isolated_offline`（完全离线隔离实验模式）**。

- 正常 M1 = 选项 b（有受控白名单的最小出站 + 隔离实验数据/凭据）；
- 降级 = `isolated_offline`：任务容器没有任何外部网络出口（如 `--network none` 或外部强制点全拒绝，仅 loopback），不执行真实 provider/git 外部调用，只允许离线回放/链路/工具本地实验；
- **降级不是失败掩饰，也不是 M1 通过**：`isolated_offline` 下的任何结果都不能计入 A/B/C/D 实跑完成；只能用于保留链路证据/定位问题，修复后重跑完整探针与 M1 实跑。

### 4.2 触发条件（任一命中即触发）

1. 任一 deny 用例出现连通/握手成功/HTTP 响应/DNS 响应（白名单外或允许域名未授权端口/协议实际可达）——尤其是 `D1-git-ssh` / `D4-provider-plaintext-http` / `D11-unlisted-sni`；
2. 任一 deny 用例缺少强制点拒绝证据，或拒绝证据无法对应到窗口/用例（无法证明是策略拒绝而非目标恰好不可达）；
3. 任一 allow 用例失败（DNS 失败、TLS 证书校验失败、无 HTTP 响应）——在修复并重测前不得带病开跑；
4. 强制点被识别为仅 IP 白名单/不能校验 SNI，或未覆盖 IPv6，或允许明文/其它端口，或容器可修改网络规则（host 网络/特权/Docker socket）；
5. 配置与受审 profile/白名单摘要不一致（`policy_digest` 校验失败、临时加域名/端口、未升 `profile_version` 或 Owner 未审）；
6. 镜像 digest/profile 版本不符、运行不在 Mars 单机或不在 Owner 授权窗口；
7. 证据窗口内出现未列外联/入站连接，或审批/白名单发现旁路（例如元数据可达、DNS 外送异常）；
8. 发现秘密值进入迁移包或探针/日志泄露秘密（同时按 docs/14 选项 b 受限凭据处置）。

### 4.3 降级处置流程

1. **未开跑即阻断**：不启动/不继续真实任务执行；把 profile 显式标记为 `isolated_offline`（本轮无外网）；
2. **已开跑立即收口**：停止派发/冻结（复用 E3/Runner 既有停止边界与未知效果复核，不宣称撤回已发请求），保留现场与证据；
3. **证据保全**：保存 FAIL 的 `probe_report.json`、配置摘要、强制点日志、环境与时间窗口；禁止删除/篡改拒绝记录；
4. **凭据处置**：如存在疑似外泄（provider key/git token），按实验低权限凭据立即吊销/轮换（不写入日志/文档）；
5. **修复与复测**：修复强制点/配置/镜像，按流程更新摘要与 Owner 审批；**重新跑完整 §3 探针**（不能用局部重测或修改用例把 FAIL 变 PASS）；通过前保持 `isolated_offline`；
6. **如实记录**：在 M1 实跑记录中写明触发条件、降级时间、影响范围、复测结果；未达成真实白名单门禁的实跑不得宣称 M1 完成。

---

## 5. 脚本草案与当前试运行证据（非 Mars 实测）

### 5.1 脚本设计

- `experiments/m1/egress-whitelist/probe_egress.py`：仅 Python 3 标准库（`socket`/`ssl`/`json`/`hashlib`/`argparse`），无第三方依赖、无秘密输入、不接入产品。
- `experiments/m1/egress-whitelist/whitelist.m1-isolated.json`：§2 白名单与 §3 用例的机器可读配置；`policy_digest` 对**除 `policy_digest` 自身外的整份配置**计算：规范 JSON = 键排序、紧凑分隔符（`,` 与 `:`）、UTF-8 直接输出（`ensure_ascii=False`）后取 SHA-256 并加 `sha256:` 前缀；配置漂移即校验失败（`--validate-config`）。
- 模式：
  - `--validate-config`：校验字段、类型、摘要一致性、allow/deny 用例引用合法性；
  - `--print-digest`：打印规范摘要（修改白名单后重新生成并更新）；
  - `--self-test`：不访问外网的内部自检（本机 loopback 启临时 TCP 服务器验证拒绝探针在「端口开放=违规 / 端口关闭=拒绝」两种结果上都判定正确；合成结果验证 PASS/FAIL/证据缺失/摘录被篡改路径）；
  - 实测模式：执行全部 allow/deny 探针并写 `probe_report.json`；必须提供 `--evidence-file` 才可能 PASS（缺证据 fail-closed）。
- 证据文件形状（与 `validate_evidence()` 校验一致；示例时间戳仅作格式示意，`window_audit` 必填，事件必须覆盖全部 16 个 deny 用例，重复/未知 `case_id` 拒绝）：

```json
{
  "schema_version": 1,
  "source": "mars host firewall/proxy log path or command",
  "window_start_unix_ms": 1766361600000,
  "window_end_unix_ms": 1766365200000,
  "summary_denied_count_delta": 16,
  "deny_events": [
    {"case_id": "D1-git-ssh", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361620000},
    {"case_id": "D2a-git-http", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361621000},
    {"case_id": "D2b-git-protocol", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361622000},
    {"case_id": "D3a-provider-http", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361623000},
    {"case_id": "D3b-provider-8443", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361624000},
    {"case_id": "D4-provider-plaintext-http", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361625000},
    {"case_id": "D5-unlisted-domain", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361626000},
    {"case_id": "D6-unlisted-ip", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361627000},
    {"case_id": "D7a-public-dns-udp", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361628000},
    {"case_id": "D7b-public-dns-tcp", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361629000},
    {"case_id": "D7c-public-dns-udp-alt", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361630000},
    {"case_id": "D8-metadata", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361631000},
    {"case_id": "D9-rfc1918-placeholder", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361632000},
    {"case_id": "D10-ipv6-unlisted", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361633000},
    {"case_id": "D11-unlisted-sni", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361634000},
    {"case_id": "D12-provider-8080", "denied": true, "evidence_ref": "rule/line ref", "observed_at_unix_ms": 1766361635000}
  ],
  "window_audit": {
    "no_unlisted_outbound_allowed": true,
    "no_inbound_connections": true,
    "evidence_ref": "firewall audit log path/line ref",
    "checked_at_unix_ms": 1766365100000
  }
}
```

### 5.2 已完成的试运行（本仓库，非 Mars）

- `python3 -m py_compile experiments/m1/egress-whitelist/probe_egress.py` → 通过；
- `--print-digest` → `sha256:c3d9efaa829066730d6c210af5a316c907a741347d9c2af1881d28e235ab6836`（与配置内 `policy_digest` 一致）；
- `--validate-config` → `CONFIG VALID profile_id=opencode-v1-m1-isolated profile_version=1 policy_digest=sha256:c3d9efaa829066730d6c210af5a316c907a741347d9c2af1881d28e235ab6836 config_sha256=5492558637c964ad7a59c10c2d23b15e3dd8e6818d032c5c89753142b1ae4ba9`（退出码 0）；
- `--self-test` → `SELF-TEST checks=17 failures=0`（覆盖配置校验/摘要漂移、合成 PASS/FAIL、证据缺失/不足/重复/未知事件、窗口审查、resolver 匹配/不匹配、loopback TCP 开放端口违规 vs 关闭端口拒绝、loopback HTTP 响应违规、非 HTTP 应答字节违规）；
- 失败路径退出码 64 实测：篡改配置（摘要不匹配）、配置不存在、非对象 JSON `--print-digest`、`--timeout nan` 均显式报错并返回 64（不进入探针、不误报 PASS）。
- **不**把本机试运行当作出口白名单已生效证据；Mars 实跑（§3.1–§3.3）尚未执行。

### 5.3 M1 实跑接入清单（Owner 过目后）

1. Owner 审阅 §2 白名单（确认 provider 仍为 `open.bigmodel.cn`、测试 git 仓库与 DNS resolver 地址），生成/确认 `policy_digest` 并写入 profile 与包 policy；
2. 在 Mars 配置容器外强制点（默认拒绝、SNI/域名、端口/协议、IPv4/IPv6、拒绝日志/计数器）与 `--network host` 等禁止项；
3. 容器启动后按 §3 执行探针并采集拒绝证据，归档报告；
4. PASS 才进入 M1 首次实跑；FAIL 按 §4 降级为 `isolated_offline` 并记录，修复后重测。
