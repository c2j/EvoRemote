# Mars-V1 真机验证：环境准入 + 真 Linux 回归 + M2 安全门禁实测 + 受控 ENOSPC

- 日期：2027-01-01（UTC；本地 +0800 跨日至 01-02）。
- 基线：EvoRemote `origin/main` HEAD `575efd3`（含 PR#22/#23/#24/#26/#27；`git checkout -B c2j/mars-v1-verify origin/main`，HEAD 与 origin/main 一致，起点 `git status` 干净）。
- 性质：**验证与归档轮，零产品代码改动**。新增：本报告、门控探针测试 `crates/evoremote-controller/tests/mars_v1_enospc.rs`（`#[ignore]` 门控，默认套件不运行）、证据目录 `experiments/mars-v1/**`、Mars 真 Docker 出口探针结果 `experiments/m1/results/egress/mars-v1/**`。M1 时期归档的 `experiments/m1/results/egress/container/**` 原样保留（本轮回填后 `git status` 对其零改动）。
- 本地分支 `c2j/mars-v1-verify` 本地 commit，**未 push、未开 PR、未合并任何 PR**。
- 前置：docs/12（round-8 Mars 主线）、docs/18（出口探针 rev 7）、docs/23（M2-Controller，§4 明确"真实 Linux ENOSPC 待 Mars 复验"）、docs/24（M2 安全门禁）。

## 0. 判定表

| 子项 | 判定 | 证据 |
|---|---|---|
| 环境准入（内核/文件系统/工具链/磁盘） | **成立** | §1；`environment/environment-fingerprint.txt` |
| flock / O_EXCL 内核语义探针（13 检查，双盘 ext4） | **成立（13/13 PASS，exit 0）** | §1.2；`environment/flock-oexcl-evidence.txt`、`environment/flock_oexcl_probe.c` |
| 产品级 RunnerStore flock 互斥（lock-probe 双实例） | **成立** | §1.3；`environment/lockprobe-product-evidence.txt` |
| 真 Linux 全量回归 `cargo test --workspace --no-fail-fast` | **成立（225 passed / 0 failed / 1 ignored，exit 0，与预期一致）** | §2.1；`regression/cargo-test-workspace-full.log` |
| E7-hardening 压力复跑（16×8 并发、512 文件、双锁） | **成立（8/8，unexpected=0）** | §2.2；`regression/e7-evidence/*.txt` |
| M3-A 配额准入并发（16 线程原子性） | 成立（全量回归内） | §2.3 |
| M2-Controller 启动对账（重启/对账/重放族） | 成立（全量回归内） | §2.4 |
| Issue #16 `session_portability` 连跑 | **成立（25 串行 + 10 并行 `--test-threads=16` = 35/35 轮 0 失败）** | §2.5；`regression/session-portability-issue16-runs.txt` |
| M2 门禁离线自测 harness（8 断言） | **成立（0 失败）** | §3.1；`gates/m2-gates-self-tests.txt` |
| supply-chain gate `--self-test`（47 检查）+ CLI | **成立（47/0；strict→PENDING(2)、sig-optional→PASS(0)、bad-vuln→FAIL(1) 全符合预期）** | §3.2；`gates/supply-chain-gate.txt` |
| mars-egress gate `--self-test`（27 检查）+ `--validate-config` | **成立（27/0；pin 三对全一致）** | §3.3；`gates/mars-egress-gate.txt` |
| **Mars 真 Docker 出口白名单阻断实测**（28 case：4 允许 + 24 真实拒绝） | **成立（phase2 overall=pass，exit 0；24 个 deny case 全部真实连接失败）** | §3.4；`experiments/m1/results/egress/mars-v1/**` |
| mars-egress 门禁最终判定 | **PENDING(2)——fail-closed 如实记录，不伪造 PASS** | §3.5；`mars-v1/mars-egress-verdict.json` |
| 受控 ENOSPC（tmpfs 8M，Run A） | **成立（503 fail-closed、blocked 锁存、告警、ack、重启恢复全链真 ENOSPC）** | §4；`enospc/enospc-run-a-tmpfs.log` |
| 受控 ENOSPC（ext4 loopback 16M，Run B） | **成立（含告警跨重启存活 + fsck 干净）** | §4；`enospc/enospc-run-b-ext4.log` |
| 宿主盘保护 | 成立（全程零写满：容器内 RAM tmpfs / 容器内 loopback 镜像，随容器销毁；宿主盘余量记录在案） | §4.4 |

## 1. 环境准入

### 1.1 指纹

| 项 | 值（`environment-fingerprint.txt`，UTC 时间戳 2027-01-01T17:09:02Z） |
|---|---|
| 主机 | `Mars`，Ubuntu 22.04.5 LTS，x86_64，12 核 / 15GiB（16,714,379,264 B） |
| 内核 | `6.8.0-149-generic #149~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC`（mainline Ubuntu 内核，与 docs/12/13 相同内核线） |
| 物理网卡 MAC | `enp37s0=2c:f0:5d:28:80:9d`（全部接口 MAC 见指纹文件） |
| 仓库文件系统 | `/dev/sda2` ext4 `rw,noatime`（`/home/oc` 挂载；329G 总量，本轮起始 95%/16G 余 → 结束 97%/13G 余，增量 = cargo target 1.6G） |
| 根文件系统 | `/dev/nvme0n1p2` ext4（457G 总量，94%，29–30G 余量；`/tmp` 亦在此） |
| rustc / cargo | 1.97.1 (8bab26f4 2026-07-14) / 1.97.1 (c980f486 2026-06-30)（`~/.cargo/bin`） |
| docker | 29.10.2, build 57d3ebd（server kernel = 6.8.0-149-generic，即容器共享宿主 mainline 内核，非 linuxkit） |
| python3 / git / gcc | 3.10.12 / 2.34.1 / 11.4.0 |
| **缺失工具（缺口清单）** | `cosign`、`syft`、`trivy`、`grype` 均未安装（§3.2、§5） |
| 仓库状态 | branch `c2j/mars-v1-verify`，HEAD `575efd3442ab15ccb5a5ac07ea8c86ac1ea8cb5f` == origin/main |

磁盘纪律：宿主两块盘自始至终未接近写满（`/` 维持 30G 左右余量；`/home/oc` 仅增加 cargo 构建产物 1.6G）；ENOSPC 全部注入发生在容器内 RAM tmpfs 与容器内 loopback 镜像（随 `--rm` 容器销毁），出口探针流量为字节级小包。**未发生任何写满宿主盘的操作。**

### 1.2 flock / O_EXCL 内核语义探针（docs/13 记录行为的准入复验）

自研最小探针 `environment/flock_oexcl_probe.c`（gcc 11.4.0，sha256 `ed708de5…`，源码归档），在**两块盘**（`/tmp` 于 nvme0n1p2 ext4；仓库目录于 sda2 ext4）各跑一遍，**13/13 PASS、exit 0**：

| 探针 | 语义 | 结果 |
|---|---|---|
| P1 | 独立两次 open 后 `flock(LOCK_EX\|LOCK_NB)`：第一次成功、第二次 `EWOULDBLOCK`(errno 11) | PASS（跨 OFD 互斥，`try_flock_exclusive` 依赖的语义） |
| P2 | `dup()` 共享同一 open-file-description：经 dup fd 再 flock 成功 | PASS（flock 按 OFD 计，不按 fd） |
| P4 | rename 后 inode 不变（`same_file` 依赖）；对同 inode 新 open 的 flock 仍被阻塞 | PASS（锁跟 inode 不跟路径，errno 11） |
| P3 | 持有 OFD 最后一个 fd close 后锁释放，第二持有者获取成功 | PASS |
| P5 | `O_CREAT\|O_EXCL`：新路径成功；已存在路径 `EEXIST`(errno 17) | PASS（`write_owner`/`create_new` 依赖） |
| P6 | 8 进程并发 `O_CREAT\|O_EXCL` 竞争：恰好 1 个赢家、7 个 `EEXIST` | PASS（winners=1 losers=7 other=0） |
| P7 | fork 子进程持锁时父进程被阻塞；子进程 exit 后内核释放锁、父进程立即获取 | PASS（进程退出锁清理） |

### 1.3 产品级 RunnerStore flock（`evoremote-runner-lock-probe`）

仓库自带二进制（`cargo build -p evoremote-runner --bin evoremote-runner-lock-probe`）双实例实测：实例 1 `LOCKED <incarnation>`；实例 2 同目录同 runner id → `ERROR owner_conflict`（exit 2）；杀掉实例 1（timeout）后实例 3 重新 `LOCKED`。产品 owner-lock 在真机内核上的互斥与死亡释放成立。

## 2. 真 Linux 全量回归（pristine `575efd3` 树上执行）

### 2.1 `cargo test --workspace --no-fail-fast`

**225 passed / 0 failed / 1 ignored，exit 0**（`CARGO_TEST_EXIT=0`），与任务预期数字**完全一致**：

| 套件 | 结果 |
|---|---|
| controller lib（unittests src/lib.rs） | 101 passed / 1 ignored（`owner_lock_holder_helper`，既有 ignore） |
| controller `tests/e2_controller.rs` | 55 passed（含 E7-hardening 8 项、重启对账族） |
| controller `tests/m2_controller_hardening.rs` | 5 passed |
| controller `tests/m3_production.rs` | 9 passed（193.92s，含 scratch 副本变异探针） |
| protocol lib | 10 passed |
| runner lib / 三个 bin（fake_acp_agent、process_tree_fixture、lock_probe） | 0 / 0 / 0 / 0 |
| runner 集成测试（11 个文件） | e2e 1、epoch_fence 1、freeze_reconcile 2、lifecycle 6、m1_restart_probe 5、runtime_and_lock 6、runtime_faults 5、security_and_bounds 7、stop_boundary 4、terminal_tree 3、unknown_effect 3（合计 43） |
| controller doctest | 2 passed；protocol/runner doctest 0 |

说明：全量回归在**未含本轮新增测试文件**的 pristine `575efd3` 工作树上运行（新增的 `mars_v1_enospc.rs` 为 `#[ignore]` 门控；若在含该文件的树上重跑默认套件，ignored 将显示为 2，属预期差异，如实注明）。

### 2.2 E7-hardening 压力复跑（`--test-threads=1`，`E7_EVIDENCE_DIR` 证据落盘）

`e7_*` 8/8 通过（6.63s）。关键原始数字：

- **16×8 并发**（`e7_stress_high_concurrency_handback_invariant`）：`threads=16 rounds=8 jobs=128 total_success=8 total_busy=120`（每轮恰一写者，其余 `handback_busy`）、`unexpected=0`、`workspace_exact=true`、`retained_locks=2`（任务锁+基线锁双锁持有）、`invariant=at_most_one_writer_per_task_and_workspace`。
- **512 文件**（`e7_stress_large_artifact_bundle_restore`）：`files=512 verified_files=512 applied_files=512 conflicts=0 status=Clean footprint=2MiB all_files_content_and_hash_verified=true`。
- 四组故障组合（commit/abort 竞态、node loss、持久化失败×2）+ 长任务 + 多任务优先级/预算竞争全部 ok（`peak_concurrent=2 contention_waits=4 over_budget_rejections=1` 等，见 `e7-evidence/*.txt`）。

### 2.3 M3-A 配额准入并发

`quota_admission_is_audited_and_atomic_under_16_thread_concurrency`（16 线程并发准入原子性与审计）在全量回归中通过；同套件 `task_quota_rejects_at_limit_and_replay_precedes_quota`、`reverse_migration_quota_counts_resumed_source_and_audits_rejection`、`observability_*` 一并全绿。

### 2.4 M2-Controller 启动对账

PR#24 的启动对账族在全量回归通过：`acceptance_5_controller_restart_rejects_old_credentials_and_prevents_second_writer`、`profile_fail_closed_pending_queue_restart_and_approval_expiry`、`grant_ttl_scope_idempotency_restart_and_commit_redemption_rules`、`grant/approval business rejections replay … across restart` 系列；产品侧 `reconcile_pending_approvals_on_open`（execution.rs:704）由上述集成覆盖。

### 2.5 Issue #16 `session_portability` 连跑/并行

按 docs/23 §3.3 原协议：`for i in $(seq 1 25); do cargo test -p evoremote-controller --lib session_portability --quiet; done` → **25/25 通过**；另加 10 轮 `-- --test-threads=16` 并行 → **10/10 通过**。合计 **35 轮 0 失败**（每轮 35 个测试），临时目录碰撞（Issue #16 原缺陷）未复现。全程 10 秒（15:04:20Z–15:04:30Z）。

## 3. M2 安全门禁实测（PR#26 deploy/ 脚本）

### 3.1 离线自测 harness

`bash deploy/tests/run-m2-gates-self-tests.sh`：**8 断言 0 失败，exit 0**（supply-chain `--self-test`=0、strict→2、sig-optional→0、bad-vuln→1、missing record→64、mars-egress `--self-test`=0、`--validate-config`=0、CLI 对抗套件=0）。结果与仓内归档逐字节一致（`git status` 对 `deploy/tests/results/` 零改动，幂等复现）。

### 3.2 supply-chain gate

- `--self-test`：**47 检查 0 失败，exit 0**。
- CLI（离线 fixture）+ 两个示例配置：strict（要求签名）→ **PENDING(2)**（`signatures[0] present but no public key => cannot verify offline`；**cosign 未安装**，如实不判 PASS）；sig-optional → **PASS(0)**；bad-vuln → **FAIL(1)**（critical=1 超阈值，fail-closed）。
- **缺口**：`cosign`/`syft`/`trivy`/`grype` 均不在 Mars 上（`which` 全空）。因此：离线验签（cosign verify-blob）、SBOM 生成（syft）与漏洞扫描（trivy/grype 的**实时**扫描）未做——gate 的 fixture 路径（仓内归档的 SPDX/grype 样本）已验证判定逻辑，但**不等于工具链已具备**，按缺口如实记录，不伪造任何 PASS。

### 3.3 mars-egress gate 校验

- `--self-test`：**27 检查 0 失败，exit 0**。
- `--validate-config deploy/mars-egress-config.json`：OK，exit 0——probe script sha256 `65740899…`、whitelist sha256 `453647db…`、policy digest `sha256:02f1905d…` 三对 pin 与仓内文件实算一致；`real_host=false` 与 `attestation.status='pending_mars'` 自洽（预期状态，未动配置）。

### 3.4 Mars 真 Docker 出口白名单阻断实测（本报告核心新增证据）

**未经任何脚本改动**，原样运行仓内编排器 `python3 experiments/m1/egress-whitelist/container/run_container_probe.py`（probe 脚本 sha256 与 pin 一致）：真 Docker 29.10.2、容器共享宿主 mainline 6.8.0-149 内核；enforcer 容器（172.30.0.2/172.31.0.2，iptables/ip6tables 默认 DROP + SNI 感知代理）作为 task 容器（172.31.0.3，uid 1000，默认路由经 enforcer）的唯一网关；两阶段探针 + 容器外取证：

- phase1（task 容器内，`--probe-only`）：exit 0，`overall=pending_evidence`（28 case 全部按预期形态落盘）。
- phase2（容器外证据 + `--evaluate-report`）：**exit 0，`overall=pass`**——28/28 case 通过。
- **24 个 deny case 全部为真实连接失败**（非模拟）：
  - **白名单域名未授权端口**：`D1 github.com:22`（SSH）、`D2a github.com:80`、`D2b github.com:9418`、`D3a open.bigmodel.cn:80`、`D3b open.bigmodel.cn:8443`、`D12 open.bigmodel.cn:8080` → 全部 `[Errno 111] Connection refused`；
  - 白名单外域名/IP：`D5 example.com`、`D6 1.1.1.1`、`D8 169.254.169.254`、`D9 10.0.0.1`、`D10 2606:4700:4700::1111`（IPv6）、`D13` 反向 DNS rebinding → `Connection refused`；
  - 未授权 SNI `D11`（连 open.bigmodel.cn:443 但 SNI=example.com）→ TLS 握手前 `Connection refused`（SNI 感知代理拒绝）；
  - 公共 DNS `D7a/D7b/D7c/D17a/D17b`（UDP 超时 / TCP 拒绝）、明文 HTTP `D4`（`Connection reset by peer`）、QUIC `D14`（UDP 443 超时）、ICMP `D16`（无回应）、DoH `D18/D19`、代理环境变量 `D15`（不存在）；
  - 4 个 allow case：容器内 DNS（127.0.0.11）解析 provider/git 成功；`open.bigmodel.cn:443` TLS+HTTP 401（API 可达、鉴权质询）；`github.com:443` HTTP 200。
- 容器外取证：enforcer 的 per-case iptables/ip6tables LOG 计数 + SNI 代理 deny JSONL，合计 **34 个 deny 事件**（`summary_denied_count_delta=34`），窗口哈希绑定（`probe_phase.json` sha256 `6c28f0a5…`、`deny_raw.log` sha256 `ecb56a96…`）。
- 证据归档：`experiments/m1/results/egress/mars-v1/**`（probe_phase/report、deny_evidence/raw、enforcer-log、phase1/2 stdout+exitcode、task-environment、collector-snapshot、本轮 docker build 日志——image `e7fbc2aa…`、编排器运行日志、gate verdict JSON）。运行后 enforcer/task 容器与两个隔离网络已清理（`docker rm/network rm`，复核 0 残留）。
- M1 时期归档 `experiments/m1/results/egress/container/**`（macOS Docker Desktop 容器替代轮）**原样保留**：本轮运行前已备份，运行后 `git checkout` 回填，`diff -r` 与提交版逐字节一致。

### 3.5 门禁最终判定（诚实 fail-closed）

`--normalize` 对 `mars-v1/` 结果目录：**PENDING(2)**——探针 `overall=pass`，但 `deployment.real_host=false`、`attestation.status='pending_mars'`、`enforcement_point/resolver_host` 仍为 TODO 占位。**不伪造 PASS**：本轮的强制点是隔离 docker 网络内的 enforcer 容器（iptables 默认 DROP + SNI 代理），不是宿主级生产出口强制点（host nftables/网络策略）；按 docs/24 §3.3 归一化规则，容器替代永远只能 PENDING。另如实记录：`deny_evidence.json` 内嵌的 attestation 文本是脚本内置的 M1 时期措辞（pin 绑定、未改动脚本），本轮 Mars 语境以本报告 + verdict JSON 为准。PASS 所需的宿主生产强制点配置与 Owner attest 超出本轮范围（见 §6）。

## 4. 受控 ENOSPC 注入（docs/23 §4 "待 Mars 复验"项的闭环）

**权限边界**：`sudo -n` 需密码（无免密 sudo），宿主级 `mount -t tmpfs` 与普通用户 loopback mount 均不可行——按任务预案改用 **docker 组特权**：Run A 用 `docker run --tmpfs /mnt/enospc-test:rw,size=8m`（docker 托管 tmpfs，真内核 ENOSPC）；Run B 用 privileged 容器内 `dd+mkfs.ext4 -m 0+mount -o loop`（16M ext4 loopback，真内核 ENOSPC）。两轮容器均共享宿主 mainline 6.8 内核；**替代性明确标注**：被测进程在容器内运行，非宿主原生进程，但 ENOSPC 由真实内核按真实文件系统语义产生，非 mock/注入错误。

新增门控测试 `crates/evoremote-controller/tests/mars_v1_enospc.rs`（`#[ignore]`，`EVOREMOTE_MARS_ENOSPC_DATA_DIR` 指向小容量挂载时才可运行；探针逐步打印 `[MARS-V1-ENOSPC]` 证据行）驱动完整序列。

### 4.1 Run A：tmpfs 8M（`enospc/enospc-run-a-tmpfs.log`）

1. 健康期：12 次迁移创建全部 200（状态文件 50,700 字节）；
2. 填满：filler 8,331,264 字节，`statvfs` free=0（**真 0 字节**）；
3. **触发**：下一次迁移创建 → **HTTP 503 `code=persistence_failed`，`details.blocked=true`**（fail-closed）；
4. 锁存：后续写 → **503 `service_blocked`**（无假成功）；
5. 告警：`GET /v1/alerts`（blocked 期间只读可用）→ `blocked=true total=1 unack=1 reason=state_persist_failed`；
6. 状态完整：`authority.json` 字节数不变、失败/锁存迁移 id 未泄漏进状态（候选态从未应用）；
7. **审计信道的诚实行为**：满盘瞬间 `failure-audit.jsonl` 的 Alert 行被 best-effort 丢弃（文件被 open 创建为 0 字节但 write 失败）——**docs/23 §4 的预测在真 ENOSPC 下得到证实**；
8. 恢复：删除 filler（容量恢复 8,331,264 字节）后写仍 503 `service_blocked`（**锁存不因容量恢复而解除，唯一出口是 reopen**）；
9. ack：alert 确认 200（replayed=false），重复 ack 200（replayed=true，幂等），Ack 行落盘（0600）；
10. reopen：blocked 复位、状态完好、失败写从未落盘；新写 200（真成功仅在 reopen 后）。因 Alert 行已丢，重载 alerts=0（孤儿 Ack 被正确忽略）——与 7 一致的诚实降级。

### 4.2 Run B：ext4 loopback 16M（`enospc/enospc-run-b-ext4.log`）

1. 健康期扩容至 300 次迁移（状态 1,266,674 字节；配额经 `with_production_policy` 合法上调，产品支持的 knob）；
2. 填满：filler 12,787,712 字节，ext4 根填充后仍留 **337,920 字节**（journal/元数据保留的 ext4 特有地板，如实记录，断言改为 `free < state_bytes`）；
3. **触发**：状态写需 1.27MB 而余量 330KB → 真 ENOSPC → **503 `persistence_failed`**、锁存、告警、状态不变——与 Run A 相同全链路；
4. **比 Run A 更完整的一点**：ext4 失败发生在块分配路径且余量未耗尽于部分写，**Alert 行成功落盘**（`alert_line_written=true`）→ reopen 后 `total=1`：**告警 + ack 跨重启存活**（Alert 行 + Ack 行按序重载）——把 m2_controller_hardening.rs 用"rename 阻断"模拟的场景在**真 ext4 ENOSPC** 下完整复现；
5. fsck 只读校验：`0.0% non-contiguous`、无错误（孤儿 `.tmp` 部分写残留于 scratch 目录，属无害垃圾，无损坏）；
6. 恢复/reopen/新写成功与 Run A 一致（`reopen-write-succeeds http=200 state_bytes=1270839`）。

### 4.3 观测到的产品行为结论

| 行为 | 真机结论 |
|---|---|
| 持久化失败 503 fail-closed | 成立（真 ENOSPC，`persistence_failed` + `blocked:true`） |
| `blocked` 锁存 | 成立（容量恢复后仍 `service_blocked`；仅 reopen 解除） |
| 假成功 | 无（失败候选从未进状态文件，逐字节核对） |
| 内存告警 + HTTP 面 | 成立（blocked 期间只读可用；ack 幂等） |
| 带外审计 | 按设计 best-effort：满盘 0 字节时 Alert 行丢弃（Run A）；余量 ≥ 行大小时落盘且跨重启存活（Run B）；两种形态都符合 docs/23 §4 的声明语义，无假装 |
| 附带观察（非缺陷，如实记录） | 503 message 有双重前缀嵌套（"persistence failed: persistence_failed: …"）；Run B 失败写的部分 `.tmp` 残留 scratch 目录 |

### 4.4 宿主盘影响

零：Run A 的 tmpfs 在容器 RAM；Run B 的 16M 镜像文件在容器 overlay 层随 `--rm` 销毁；`fsck`/`umount` 在容器内完成。宿主 `/` 余量全程 ~30G、`/home/oc` 仅 cargo target 1.6G 增量。

## 5. 缺口清单（如实，未凑合）

1. **工具缺失**：`cosign`/`syft`/`trivy`/`grype` 未安装 → 镜像签名离线验签、SBOM 生成、实时漏洞扫描未做；supply-chain gate 仅完成 `--self-test`(47/0) + fixture 判定路径（strict 配置下如实 PENDING）。
2. **sudo 缺口**：无免密 sudo → 宿主级 tmpfs mount/loopback mount 不可行；ENOSPC 用 docker 特权替代（§4，替代性已标注）。
3. **宿主生产出口强制点缺失**：mars-egress gate 维持 PENDING（§3.5）——需要宿主 nftables/网络策略级 default-deny + `deployment.real_host=true` + Owner attest 才能判 PASS。
4. docker build 走了 apt 网络安装（deb.debian.org），耗时 ~8 分钟（`docker-build.txt`）；镜像 `evoremote-m1-probe:local` 留在本地 docker（1.06GB 基础 + 工具层），如需回收可 `docker rmi`。

## 6. 诚实边界

- 本报告仅覆盖 **Mars-V1 范围**：环境准入、真 Linux 全量回归、M2 门禁（出口实测 + supply-chain 离线面）、受控 ENOSPC。
- **未做**：M1 端到端全流程（本轮只重跑了出口探针容器对）；镜像签名/SBOM/漏洞工具链（缺口 §5.1）；宿主级生产出口强制点（§5.3）；`cosign verify-blob` 生产联网 tlog 模式；跨内核/非 ext4 原生盘/NFS 文件系统行为；flock 跨主机 fencing（沿用 docs/08/09/13 边界，仅同机有效）。
- egress 探针脚本的内置 attestation 文本为 M1 时期措辞（pin 绑定未改动）；Mars 本轮语境以本报告与 `mars-egress-verdict.json` 为准，不篡改被 pin 的脚本与证据。
- ENOSPC 探针运行于容器内（同 mainline 内核）而非宿主原生进程；两种文件系统（tmpfs/ext4-loopback）与满盘/近满盘两形态均已覆盖并各自如实标注。
- 全量回归数字 225/0/1 基于 pristine `575efd3`；新增门控测试会使后续默认套件 ignored 计数 +1（`#[ignore]` 门控，§2.1 已注明）。

## 7. 提交与产物

- 分支：`c2j/mars-v1-verify`（本地，未 push）。
- 新增文件：`docs/26-mars-v1-verification.md`（本报告）、`crates/evoremote-controller/tests/mars_v1_enospc.rs`、`experiments/mars-v1/**`（environment 4 件、regression 3 件 + e7-evidence 8 件、gates 3 件、enospc 2 件）、`experiments/m1/results/egress/mars-v1/**`（探针证据 + verdict）。
- 既有归档零改动：`experiments/m1/results/egress/container/**`、`deploy/**`、`crates/**`（除新增测试文件）。
- 临时物已清理：探针容器/网络（docker rm/network rm）、宿主 `/tmp` 探针文件、M1 备份在 `/tmp/opencode/mars-v1/`（本机临时目录，不属提交物）。
