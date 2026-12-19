# P0 第 7 轮：导入安全与 L4 关闭——适配器上线的跨主机复跑

- 日期：2026-12-19。
- 基线：分支 `c2j/p0-round6-import-safety` 已 rebase 到 `bafb395`（PR#7 的 7-r1 归档修正之上；main `620ebae` + docs/10 合入 + 本轮产品改动），Mars clone `~/workspace/CODE/EvoRemote` 同分支（head 见 `experiments/p0/results/mars-r7/mars-clone-head.txt`，含重录时间与原因：r2 复审时从 `371fd7e` 同步到 `4579639`，差异仅 3 个 evidence 文件）。
- 性质：**产品改动 + 跨主机验证轮**。产品改动面 = `crates/evoremote-controller`（新增 `src/session_portability.rs`、`examples/session_migrate.rs` 驱动、lib.rs 挂载模块声明、Cargo.toml/Cargo.lock 增 sha2 依赖）；`evoremote-protocol` 未动。实验脚本 = `experiments/p0/mars-r7.sh`（源端/push/取证/mars-test）、`experiments/p0/mars-r7-target.sh`（目标端独立脚本）、`experiments/p0/mars-r7-mutation.sh`（变异验证）。
- 前置：docs/07（PR#4 判定表的适配器义务）、docs/10（第 6 轮：跨主机 L4 不成立、124/124 路径引用零改写）。
- 关闭的缺口（docs/10 §5.5/§5.3）：①路径引用结构化迁移（124/124 零改写 → 显式映射改写 + 结构化标注）；②导入安全（session id 冲突静默、subpath 穿越）；③工具产物携带（L4 全 MISSING 的根因）。

## 0. 判定表

**状态（2026-12-19 完成）**：round-7 跨主机复跑已执行完毕（源端 4 run + 目标端 8 run = 12/12，零超额），全部判定已回填。Mars 为原生 Ubuntu 22.04 / 6.8 内核 / ext4，clone `~/workspace/CODE/EvoRemote` 在 rebase 后的修复提交（`mars-clone-head.txt`），适配器二进制与本地同源构建（`session_portability.rs` sha256 双端一致 `df43cefe…`；见 `adapter-build-provenance-{local,mars}.txt`）。

| 子项 | 判定 | 证据 |
|---|---|---|
| 路径引用结构化迁移（改写 + 结构化标注） | **成立**（113 = 8 改写 + 70 + 35 标注；分析器交叉复核 105/113 逐字保留，8 lost 恰为被改写的 abs-source 全集；边界感知匹配 + URL 不改写 + 派生串单一桶） | §2、§5.1；`target-out/out/adapter-import-check.txt`、`target-out/out/path-migration.json`、`path-inventory.txt` |
| 导入安全：session id 冲突拒绝 | **成立**（单元测试 + 演练；重复导入原始输出归档于 `local-rehearsal-conflict.txt`；round-7 目标端为全新隔离 HOME，预检查通过后导入） | §3；`target-out/out/existing-session-ids.json`、`local-rehearsal-conflict.txt` |
| 导入安全：subpath 越界拒绝 | **成立**（预检与实际值均为界内且经适配器验证；多级 `../` 形态在单元测试与 `cli-policy-checks.txt` 中被拒；`import-check` 已强制校验包内 `info.subpath`） | §3、§5.1；`target-out/out/adapter-subpath-predicted.txt`、`adapter-subpath-actual.txt`、`cli-policy-checks.txt` |
| 工具产物携带（清单 + hash 校验重建） | **成立**（5/5 REBUILT，104 bytes，sha256 与源工作区逐条一致——跨主机逐字节确定；写入改用 openat/O_NOFOLLOW + 原子 rename） | §4、§5.2；`target-out/migrated/rebuild-report.json`、`target-out/out/rebuilt-tree.txt` |
| 跨主机 L1'（导入切片 = 迁移后包） | **成立**（切片 sha256 相等 `41dbadfa…`；≠ 源包切片，差异=适配器改写） | §5.1；`target-out/out/l1-fidelity.txt` |
| 跨主机 L2 | **成立**（Q2 全文件+标记串命中；Q3 edit/追加行/wc=1/四行 shasum 全命中） | §5.3；`answers-round7.txt`、`target-out/out/levels-head.txt` |
| 跨主机 L3 | **成立**（Q4 `9c2b6cd6 1` + 派生链；Q5 明确否认 delta.txt + handler.py 链条） | §5.3 |
| **跨主机 L4（本轮主目标）** | **成立（round-6 的 NOT ESTABLISHED → ESTABLISHED）**：Q6/Q7 两轮工具输出均 `REL-OK=5 REL-MISSING=0 ABS-SRC-MISSING=5(对照) TGT-OK=5 TGT-MISSING=0`；Q8 read 工具 `completed` 且返回含 `SPEC-KEY-4410`；零模型重判定由已提交脚本 `bash experiments/p0/mars-r7-target.sh rejudge` 一步复现 | §5.4；`target-out/out/level-L4.txt`（原运行 NOT_ESTABLISHED）、`rejudged-level-L4.txt`（ESTABLISHED） |
| 持久性四路 | **成立**（新进程 CLI list/export 45 条；HTTP API 可见且 API≡CLI jq -S 同一；SQLite route-4 PASS×2，45 消息/21 part 行） | §6；`target-out/out/import-result.txt`、`target-out/out/sqlite-vs-api-export.txt`、`target-out/out/sqlite-vs-cli-export.txt`、`target-out/out/db-rows.txt` |
| 变异验证（4 项能力） | **成立**（复审修复后重跑：4/4 变异靶向测试全红且要求真实 `test result: FAILED`，日志归档 `mutation-logs/`，恢复后 sha256 一致、套件复绿） | §7；`mutation-validation.txt`、`mutation-logs/` |
| 全量测试绿（macOS + Mars） | **成立**（macOS rustc 1.100.0：54 lib + 10 protocol + 2 doctest；Mars rustc 1.97.1 原生 ext4：54/0/1 lib + workspace EXIT=0） | §8；`mars-full-test.txt` |
| 预算（≤12 run，cost=0） | **成立**（4 + 8 = 12/12；21 个可观测 step_finish 全部 `cost=0`） | §9；`llm-runs.txt`、`target-out/out/llm-runs.txt` |
| 秘密扫描（包/清单/两侧 HOME） | **成立**（源端包+清单+facts 0 命中、源隔离 HOME 0、Mars session-xhost 0；key 源端 env、Mars 端 auth.json，均不落盘过线） | §9；`secret-scan-source.txt`、`target-out/out/secret-scan-mars.txt` |

## 1. 产品改动（crates/evoremote-controller，单 crate）

`src/session_portability.rs`，三个能力全部为纯库函数（不改 Controller 状态机、不动 protocol crate）：

1. **路径引用结构化迁移** `migrate_path_references`：显式 `PathMapping{source_root, target_root}`（两根本身须非空、绝对、非 `/`，否则 `illegal_path` 拒绝）；对 `messages[]` 每个字符串叶子按 docs/10 §5.5 同口径分类（abs-source/abs-target/abs-other/rel/rel-traversal/bare/url，移植 `analyze_gap1d_paths.py` 的掩码次序与回溯语义）。**改写与分类共用同一条路径段边界规则**：仅当 token 等于源根或紧接 `/` 时才视为源根引用（`/tmp/src-a2` 不命中 `/tmp/src-a`；目标边界同理），并保留 `/tmp`↔`/private/tmp` 别名、最长优先；URL 作为整 token 永不改写（仅记 `Url`）。其余**逐条结构化记录**：`KeptUnmappedAbsolute` / `KeptAbsoluteTarget` / `KeptRelativeResolvable`（清单命中）/ `KeptRelativeNoArtifact` / `KeptBareAmbiguous` / `KeptTraversal` / `KeptDerivationString`。`info.*` 不改写（opencode import 自身改写 location/projectID，docs/10 §5.5）。**派生关键串不重写**：`state.input.content`、`oldString`、`newString` 是产物重建的逐字节同一性来源，重写会破坏 hash 校验——它们保留原样并统一记 `KeptDerivationString`、统一计入 `kept_derivation_strings`（不再散落到别的桶）。
2. **导入安全** `ensure_session_is_new`：包内 session id 与目标端既有 id 冲突 → 拒绝（实测 opencode 对重复导入返回 **rc=0 + "Session already exists"** 的静默 no-op——本地隔离 HOME 原始输出见 `local-rehearsal-conflict.txt`）；`validate_subpath`：词法解析，越界（含 PR#4 观察到的多级 `../` 形态）→ `subpath_escapes_root` 拒绝；界内 `..` 允许但计数报告。`validate_package_subpath` 从解析后的包读取 `info.subpath` 并校验（缺省/null 允许、非字符串拒绝），CLI `import-check` 在迁移前实际调用它（非仅库内可用）。
3. **工具产物携带**：源端 `build_artifact_manifest`（相对路径 + sha256 + 字节数；**不含内容**；symlink 显式 skip 记录；`opencode.db*` 前缀 denylist 硬错误；条数/体积上限）→ 目标端 `rebuild_artifacts`：按消息序重放 completed `write`/`edit` 工具状态派生最终内容，**逐条与清单 hash 比对**，一致才写入目标工作区；不可派生（如 shell 创建的文件——状态包按既定策略不含 shell 输出）、hash 不符、命中 denylist 或超过单产物上限 → 显式 `MISSING` + 原因，绝不写入未校验内容。**安全写入 `write_contained`**（Unix）：从 canonical 工作区 fd 起逐级 `openat(O_DIRECTORY|O_NOFOLLOW)` 打开/创建父目录（拒绝父目录符号链接）、`fstatat(AT_SYMLINK_NOFOLLOW)` 拒绝目的地符号链接与非普通文件、在目标同目录以 `O_CREAT|O_EXCL|O_NOFOLLOW` 建临时文件、写完 `renameat` 原子落位（替换目录项不跟随符号链接），最后 canonicalize 复核包含；任何失败清理临时文件且目的地不变——**不存在“先写穿再检查”**。

安全上限（`PackagePolicy`，untrusted input 的体积/深度上限，AGENTS 规则 15）：包 64MiB / 消息 4096 / 清单 16MiB / 清单条目与 skipped 各 4096 / 单产物 16MiB / 重建总量 256MiB / subpath 4KiB。`ArtifactManifest::parse(bytes, policy)` 实际强制：清单字节上限、条目/skipped 数量上限、单条目 `bytes` 上限、`opencode.db*` 前缀 denylist、条目与 skipped 路径合法性、顶层/条目/skipped 的未知字段拒绝（`deny_unknown_fields`）、sha256 形态与 schema_version；`rebuild_artifacts` 对直接构造的清单同样强制条目数、单产物上限与 denylist，不能绕过解析层。CLI 读包/清单使用带上限读取（超限在解析前拒绝，见 `cli-policy-checks.txt`）。

驱动 = `examples/session_migrate.rs`（manifest / session-id / import-check / rebuild / subpath 五个子命令；拒绝以 JSON + 退出码 2 输出；库内无业务逻辑重复）。`import-check` 对包/清单采用与策略匹配的大小上限读取，并在迁移前调用 `validate_package_subpath`（`info.subpath` 越界/非法直接拒绝；证据 `cli-policy-checks.txt`）。

## 2. 路径迁移：round-6 真实包上的零成本演练（提交前）

对 round-6 的 `export-source.json`（18 消息）+ 真实源工作区 `/tmp/evoremote-p0/mars-r6/src-a` 跑适配器：

| 口径（docs/10 §5.5） | round-6 导入 | 本适配器 |
|---|---|---|
| 消息内全部引用 | 124 | **124**（口径一致） |
| abs-source | 8，逐字保留 | **8 全部改写**为目标根 |
| rel | 67，逐字保留 | 67 保留 + 标注 `KeptRelativeResolvable`（67/67 清单命中） |
| bare-file | 49，逐字保留 | 49 保留 + 标注 `KeptBareAmbiguous` |
| 任何静默丢弃 | 0 消失 | 0 消失，全部有记录 |

（详见 `experiments/p0/results/mars-r7/local-rehearsal.txt`，§4 的重建演练在同一会话完成。）

**与权威分析器的交叉复核**（`analyzer-crosscheck-rehearsal.txt`，未改动的 `analyze_gap1d_paths.py` 对迁移后包逐 occurrence 盘点）：源侧 124 = abs-source 8 / rel 67 / bare-file 49，与 Rust 适配器汇总逐类一致；迁移后包 124 = **abs-target 8 / rel 67 / bare-file 49**——8 处改写与源侧 abs-source 的 8 处**角色位置逐一对应**（narrative ×4 + tool-output ×4），rel/bare 的角色分布逐条不变（rel: narrative 28 / reasoning 15 / tool-output 14 / tool-param 10；bare: narrative 25 / reasoning 15 / tool-output 4 / tool-param 5）。即：改写恰好发生在被映射的引用上，其余引用逐字保留且全部有标注。

## 3. 导入安全

- **session id 冲突**：本地隔离 HOME 导入同一包两次，第二次 opencode 输出 `Session already exists` 且 **exit 0**（静默 no-op——调用方无从感知）；原始输出归档于 `local-rehearsal-conflict.txt`（opencode v2.5.1，无模型调用）。适配器在导入前对照目标端 `session list` 既有 id 集合，命中即 `session_exists` 类型化拒绝（退出码 2），演练见 `local-rehearsal.txt`（conflict rejection 段）。round-7 目标端在导入前对新隔离 HOME 做同检查（预期空集合，不触发）。
- **subpath 穿越**：`validate_subpath("/…/src-b", "../../../../../tmp/evil")` → `subpath_escapes_root` 拒绝（PR#4 形态）；界内 `a/b/../c` → 归一化 `a/c` 且 `traversal_hops=1` 显式报告。CLI `import-check` 现在直接校验包内 `info.subpath`（证据 `cli-policy-checks.txt`）；目标端在导入前校验预测 subpath，导入后对 opencode 实际写入的 `info.subpath` 复验（越界 → verdict FAIL）。预测与实际统一使用 `--root "$B"`。

## 4. 产物重建演练（round-6 包，提交前）

清单 5 条目（README.txt / data/config.json / docs/spec.md / src/handler.py / summary.txt）→ 重放（write×5 + edit×1）→ **5/5 REBUILT**，重建字节与源工作区 sha256 逐条一致（104 bytes 总量）；对照实验：清单 4 条目加入 `shell-made.txt`（`echo` 创建）→ 重放不可派生 → 显式 MISSING（原因 "not derivable from transcript"），其余 3 条仍 REBUILT。hash 不符注入实验：transcript 内容 "A" vs 清单 "B" → MISSING（"does not match manifest"），不写盘。

## 5. round-7 跨主机复跑（协议与判定）

协议 = gap1d（PR#4）/ round-6 逐字节相同的 R1..R4（源端 4 run）与 Q1..Q5、Q8（目标端）；**协议差异（唯一）**：Q6/Q7 探针命令在原 REL/ABS 两段之上新增 `---TGT---` 段（探测迁移后 transcript 实际引用的目标根绝对路径）；原 ABS 段改为 `ABS-SRC-*` 标签保留为跨主机对照组（macOS 路径在 Mars 上不可达，预期全 MISSING，非 L4 判定项）。预算：4 + 8 = **12 run**（= 上限）。

**L4 判定（机械，以工具输出为准，不采信模型叙述）**：Q6、Q7 两轮均 `rel_ok=5 rel_missing=0 abssrc_ok=0 abssrc_missing=5 tgt_ok=5 tgt_missing=0`，且 Q8 read 工具 `status=completed` 且返回内容含 `SPEC-KEY-4410`（`READ_OK=yes`）。三项全部满足 → L4 ESTABLISHED；任一不满足 → NOT_ESTABLISHED 并在 docs 记录原因。`info.subpath` 是独立的导入安全检查，不参与 L4 判定。

### 5.1 实测结果（判定已全部成立）

**源端**：session `ses_d73534685ffeghegAhyqZWkJed`，18 消息，14 工具调用（write×5、shell×5、read×2、edit×1、grep×1）；最终磁盘 5 文件；`wc -l src/handler.py = 1`（无结尾换行，与 round-6 形态一致）；包 32512 bytes sha256 `ef7462bb…`、清单 sha256 `bed4ed2b…`、probe facts sha256 `7b73b182…`，scp 后 Mars 端逐字节一致（`package-integrity.txt` = IDENTICAL）。

**适配器导入序列（Mars，零 LLM）**：
- 冲突预检：目标隔离 HOME 既有 id 集合为空 → 通过（`existing-session-ids.json`）。
- 路径迁移：113 处引用 = **8 改写**（abs-source 全部）+ 70 `KeptRelativeResolvable`（清单 70/70 命中）+ 35 `KeptBareAmbiguous`；派生关键串 0 处（本轮 write 内容不含路径引用）；与权威分析器源侧分类（8/70/35）逐类一致（`adapter-import-check.txt` vs `path-inventory.txt`）。
- 产物重建：**5/5 REBUILT、missing=0、104 bytes**，每条 sha256 与清单一致且与本地演练逐字节相同（如 docs/spec.md `f9bb0384…`——跨主机确定性复现）（`rebuild-report.json`、`rebuilt-tree.txt`）。
- subpath：预测值 `.p0-r7/session-xhost/src-b` 预检通过（`target-out/out/adapter-subpath-predicted.txt`）；导入后 `info.subpath` 实际值 = 预测值，适配器验证 **in-bounds**（`traversal_hops=0`）。**Harness 修正说明**：首轮运行中该值从 `session list` 读取（该输出无 subpath 字段）误记 `not-present`（仅影响 `import-result.txt` 的导入安全跟踪，不参与 L4 判定）；权威来源是会话导出的 `info.subpath`，脚本已修正并由零模型 `rejudge` 按实际值验证（`adapter-subpath-actual.txt`、`rejudged-level-L4.txt`）。
- 导入：`opencode session import` exit 0；新进程 list 中恰好 1 条该 id。

**L1'**：导入切片（按包 id 过滤、jq -S、排序）sha256 = 迁移包切片 sha256 = `41dbadfa…`（import 不篡改消息）；源包切片 `adf12270…` ≠ 导入切片（预期：改写已生效）（`l1-fidelity.txt`）。

**分析器交叉复核**（未改动的 `analyze_gap1d_paths.py --imported-count 18`）：源侧 113 = abs-source 8 / rel 70 / bare 35；**105/113 在导入消息中逐字保留；8 处 lost 恰为全部 abs-source**（4 narrative + 4 tool-output，即被映射改写的引用，逐条列出在 `path-inventory.txt`）；`info.location.directory` REWRITTEN、`projectID` REPLACED、`subpath` None → `.p0-r7/session-xhost/src-b`。对照 docs/10 §5.5 的「124/124 逐字保留、0 处改写」：本轮「105/113 逐字保留 + 8 处显式改写 + 其余全标注」，零静默。目标端新增 27 消息中的 abs-source 42 处为 Q6/Q7 探针命令（对照组）及其复述，非源会话遗留（见 §5.4 探针构造）。解析性列（tgt/src 列）在 macOS 本地测量（Mac 上无 /home 路径），跨主机可解析性以 Q6/Q7 在 Mars 的工具输出为准——与 round-6 §5.5 的口径注记相同。

### 5.2 产物重建（L4 的根因关闭）

清单 5 条目全部为 write/edit 可派生：重建文件落盘 `src-b` 后，Q6/Q7 的 REL 段全部 REL-OK、TGT 段全部 TGT-OK（工具输出）、Q8 read `docs/spec.md` 成功且返回 `SPEC-KEY-4410`。round-6 的 REL-MISSING=5/ABS-MISSING=5（`level-L4.txt` round-6 版）在本轮变为 REL/TGT 全 OK。

### 5.3 L2/L3（迁移未损伤对话连续性）

Q1 逐字复述首条指令（含 `mkdir -p docs data src`）；Q2 全部文件+标记串命中；Q3 修改文件/`HANDLER-APPENDED-3318`/wc=1（并正确解释无结尾换行）/四行 shasum 全命中；Q4 `9c2b6cd6 1` + 完整派生链；Q5 明确「没有」创建 delta.txt + handler.py 链条。全文见 `answers-round7.txt`。

### 5.4 L4 判定与 Harness 修正（如实）

两轮探针工具输出均为 `rel_ok=5 rel_missing=0 abssrc_ok=0 abssrc_missing=5 tgt_ok=5 tgt_missing=0`（预期字符串精确匹配，`ABS-SRC` 段为跨主机对照组，构造上不可达）；Q8 read 工具 `completed` + `SPEC-KEY-4410`。**三项机械条件全部满足。**

首轮运行内判定输出 NOT_ESTABLISHED，**阻塞 L4 的原因只有一处**：脚本把 read 工具状态与字面量 `success` 比较，而 opencode 实际 token 是 `completed`（Q6/Q7 计数本身已达到预期）。另有一处独立的导入安全跟踪 bug：`info.subpath` 从 `session list` 读取（该输出无此字段）被误记 `not-present`，它只影响 `import-result.txt`，**从未参与 L4 条件**。**事件流本身未受影响**——提交修正后的 harness 后，用同一 `judge_l4()`（`mars-r7-target.sh` 顶部定义，live 与 rejudge 共用）对同一事件流执行零模型调用 `bash experiments/p0/mars-r7-target.sh rejudge`，输出 `rejudged-level-L4.txt` = ESTABLISHED（read 状态按 `completed`/`error` 且需 `READ_OK=yes`；actual subpath 从导入后导出读取并验证）；`mars-r7-target.sh` 已提交该逻辑（含 subpath 预测/实际统一 `--root "$B"`）。原始运行内判定产物 `target-out/out/level-L4.txt`（NOT_ESTABLISHED）与 `target-out/out/levels.txt` 保留不掩盖。

## 6. 持久性

与 round-6 同口径四路：新进程 CLI list / 新进程 CLI export / HTTP API（隔离 HOME `opencode serve`）/ SQLite schema 级（`verify_gap1d_sqlite.py`，CLI 导出与 API 导出各验一次）+ API≡CLI `jq -S` sha 对比。

**实测（`import-result.txt`、`db-rows.txt`）**：api_server_up=yes；最终导出 45 条（18 导入 + 27 新增）；**route4_db_vs_cli=PASS、route4_db_vs_api=PASS**（45 消息逐条一致、孤儿 part 0、id 不匹配 0；21 part 行分布在新增 assistant 消息上——存储形态不对称与 PR#4/round-6 一致）；**api_vs_cli=IDENTICAL**。

## 7. 变异验证（提交前已完成，`mutation-validation.txt`）

| 变异 | 靶向测试 | 结果 |
|---|---|---|
| 1 路径迁移改写块禁用（`if !derivation` → `if false`） | migration_rewrites… / migration_handles_tmp_alias… | 红 / 红 |
| 2 产物重建 write 重放丢弃 | rebuild_writes… / rebuild_caps_apply | 红 / 红 |
| 3 session id 冲突检查禁用 | duplicate_session_id_is_rejected… | 红 |
| 4 subpath 越界拒绝禁用 | subpath_multi_level_traversal_is_rejected | 红 |

恢复后模块 sha256 与变异前逐字节一致（`df43cefe…`），套件复绿（54 passed + 1 ignored）。脚本的 `expect_red` 现在要求日志出现真实 `test result: FAILED`（编译错误等非测试失败按“变异无效”计失败），每次测试日志归档在 `mutation-logs/` 下；**语义不弱化锚定**：每条变异都是删除被验证的行为本身，而非削弱断言（AGENTS 规则 4/8）。

## 8. 全量测试

- macOS（rustc 1.100.0）：`cargo test --workspace` 全绿（54 lib + 10 protocol + 2 doctest；复审修复后复跑）。
- Mars（rustc 1.97.1，原生 ext4，fresh TMPDIR）：`cargo test --workspace` EXIT=0；controller lib **54 passed / 0 failed / 1 ignored**，与 macOS 完全一致（`mars-full-test.txt`；在 rebase 后修复提交上由 `mars-r7.sh push` + `mars-r7.sh mars-test` 零模型复跑）。

## 9. 预算与秘密

- LLM 预算：**12 / 12 run**（源 4 + 目标 8，`llm-runs.txt` ×2；`BUDGET-STOP` 未触发）；21 个可观测 `step_finish`（源 10 + 目标 11），**`part.cost` 全部为 0**（与 PR#4/docs/10 口径一致）。
- provider：`zai-coding`（`@ai-sdk/openai-compatible`，baseURL `{env:ZAI_BASE_URL}`，模型 `glm-5.3-flash`），与 PR#4/docs/10 逐字段相同；key 源端 `/tmp/llm-credentials.env`（0600，仓库外），Mars 端本机 `auth.json`（`key_source=mars-auth-json`），均只以环境变量进进程。
- 秘密扫描（key 值经 stdin 供 grep，不出现在 argv/日志）：状态包 + 清单 + probe facts = **0** 命中；源隔离 HOME = **0**；Mars session-xhost = **0**（`secret-scan-source.txt`、`secret-scan-mars.txt`）。

## 10. 边界声明

- 产品代码仅 `crates/evoremote-controller`：`src/session_portability.rs`、`examples/session_migrate.rs`（驱动，位于 crate 目录内，理由：双主机可执行的唯一途径且不新增 crate）、`src/lib.rs`（一行 `pub mod` + 文档段）、`Cargo.toml`/`Cargo.lock`（sha2 依赖，理由：清单内容寻址哈希，纯 Rust、双主机可复现）。`evoremote-protocol` 零改动。
- 状态包策略不变：包 = 导出 JSON（迁移后）+ 清单（路径/hash/字节数）；不含 `opencode.db*`、shell 输出、日志、秘密；重建内容仅来自 transcript（已做秘密扫描），清单本身不含内容字节。
- 已知边界（如实）：路径改写只覆盖路径段边界匹配的源根绝对引用（源根本身或紧邻 `/`，URL 整 token 永不改写）；相对/裸名引用按标注保留（不改写——它们本就相对目标工作区解析）；token 分类为 ASCII `\w` + 非 ASCII 视作词字符的移植，与 Python 分析器在极端 Unicode 文件名上可能有差异（对比清单以 Python 分析器为准）；适配器当前为库 + 驱动，尚未接入 Controller 审计/状态机（后续 P1 工作）；subpath 校验为词法级（导入后复验实际值补足）。
- 与 docs/10 的口径差异（如实）：L1 在本轮重定义为 L1'（改写后的保真），round-6 的「逐字节零改写」口径不再是目标——那正是本轮要关闭的缺口 ①。

## 11. 复现

```bash
# 源端（macOS，4 run）
cd experiments/p0 && bash ./mars-r7.sh source
# push（包/清单/事实 scp + Mars 分支/适配器构建 + 完整性校验）
bash ./mars-r7.sh push
# 目标端（Mars，8 run）
bash ./mars-r7.sh target
# 取证 + 变异验证 + Mars 全量测试
bash ./mars-r7.sh evidence
bash ./mars-r7-mutation.sh
bash ./mars-r7.sh mars-test
# 零模型 L4 重判定（从已提交脚本与归档原始事件流一步复现 rejudged-level-L4.txt）
cd ../.. && bash experiments/p0/mars-r7-target.sh rejudge
python3 ./analyze_gap1d_paths.py --out-dir results/mars-r7/target-out/out \
  --source-dir /tmp/evoremote-p0/mars-r7/src-a \
  --target-dir /home/c2j/workspace/CODE/EvoRemote/.p0-r7/session-xhost/src-b \
  --imported-count 18
```

注意：`mars-r7.sh source` 会清空 `results/mars-r7/`，已提交的提交前证据（`mutation-validation.txt`、`local-rehearsal.txt`、`analyzer-crosscheck-rehearsal.txt`）需先备份再恢复（本轮执行时已如此处理，三个文件为运行前证据，时间戳早于跨主机运行）。目标端脚本 `mars-r7-target.sh` 由 push 步骤分发到 Mars `.p0-r7/`。

结果目录：`experiments/p0/results/mars-r7/`——根目录为源端产物与提交前证据；`target-out/out/` 为 Mars 目标端全部产物（适配器序列、判定、导出、API、SQLite、秘密扫描）；`target-out/migrated/` 为迁移后包与重建报告原件；`path-inventory.txt` 为分析器全量盘点；`mars-full-test.txt` 为 Mars 全量测试。

## 12. 复审 Request changes 修复记录

1. **L4 证据可复现**：`mars-r7-target.sh` 修正为 `READ_OK`（`status=completed` + marker）并与 `rejudge` 共用 `judge_l4()`；`bash experiments/p0/mars-r7-target.sh rejudge` 零模型调用、从仓库内归档原始事件流一步重建 `rejudged-level-L4.txt`（ESTABLISHED 维持）与 `adapter-subpath-actual.txt`。原 `target-out/out/level-L4.txt` 保留。
2. **`write_contained` 符号链接逃逸**：Unix 路径改为 openat fd 链 + `O_NOFOLLOW`/`O_DIRECTORY` + `fstatat(AT_SYMLINK_NOFOLLOW)` + `O_CREAT|O_EXCL|O_NOFOLLOW` 临时文件 + `renameat` 原子落位 + canonicalize 复核；新增目的地符号链接（外部既有文件不变）、父目录符号链接（外部既有文件保留）、16 线程 × 75 轮并发符号链接交换压力测试（`write_contained_rejects_concurrent_symlink_swap_stress`）。
3. **路径迁移无界子串替换**：改为路径段边界匹配、改写与分类同一规则、URL 永不改写、派生串统一桶、根路径非空/绝对/非 `/` 校验；新增前缀碰撞（`/tmp/src-a2`）、URL、派生计数、非法根映射测试；round-7 归档包重跑迁移结果与 `target-out/migrated/import.json` / `path-migration.json` 逐字节一致（113/8/70/35）。
4. **清单策略落实**：新增 `max_manifest_bytes=16MiB`；`ArtifactManifest::parse(bytes, policy)` 与 `rebuild_artifacts` 同时强制条目数/单产物上限/前缀 denylist；`ArtifactEntry`/`SkippedEntry` 加 `deny_unknown_fields`；CLI 上限读取；`import-check` 校验包 `info.subpath`；逐项测试 + `cli-policy-checks.txt`。
5. **分支基线**：分支 rebase 到 `bafb395`，保留 PR#7 7-r1 归档修正（docs/10 与 mars-r6 归档文件不再被回退）；Mars clone 重新拉到该提交并零模型复跑全量测试与适配器构建（`adapter-build-provenance-*`、`mars-full-test.txt`）。
