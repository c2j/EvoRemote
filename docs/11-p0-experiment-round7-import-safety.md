# P0 第 7 轮：导入安全与 L4 关闭——适配器上线的跨主机复跑

- 日期：2026-12-19。
- 基线：分支 `c2j/p0-round6-import-safety`（main `620ebae` + docs/10 合入 + 本轮产品改动），Mars clone `~/workspace/CODE/EvoRemote` 同分支。
- 性质：**产品改动 + 跨主机验证轮**。产品改动面 = `crates/evoremote-controller`（新增 `src/session_portability.rs`、`examples/session_migrate.rs` 驱动、lib.rs 挂载模块声明、Cargo.toml/Cargo.lock 增 sha2 依赖）；`evoremote-protocol` 未动。实验脚本 = `experiments/p0/mars-r7.sh`（源端/push/取证/mars-test）、`experiments/p0/mars-r7-target.sh`（目标端独立脚本）、`experiments/p0/mars-r7-mutation.sh`（变异验证）。
- 前置：docs/07（PR#4 判定表的适配器义务）、docs/10（第 6 轮：跨主机 L4 不成立、124/124 路径引用零改写）。
- 关闭的缺口（docs/10 §5.5/§5.3）：①路径引用结构化迁移（124/124 零改写 → 显式映射改写 + 结构化标注）；②导入安全（session id 冲突静默、subpath 穿越）；③工具产物携带（L4 全 MISSING 的根因）。

## 0. 判定表

**状态（2026-12-19，Mars 待恢复）**：产品改动与全部代码侧证据已完成并入库；round-7 跨主机复跑（§5/§6/§8-Mars/§9 实测）**待 Mars 恢复执行**——Mars（192.168.1.19）自约 12:10 起离电/离网，ping 100% 丢包、22 端口不通，Owner 物理检查开机中（Coordinator 已独立确认：ARP 无条目、无 WoL 条件）。恢复后按 §11 复现序列执行 source→push→target→evidence→mars-test 并回填本表全部 TBD。

| 子项 | 判定 | 证据 |
|---|---|---|
| 路径引用结构化迁移（改写 + 结构化标注） | TBD | §2；`adapter-import-check.txt`、`path-migration.json` |
| 导入安全：session id 冲突拒绝 | TBD | §3；单元测试 + `rejected/` 演练 |
| 导入安全：subpath 越界拒绝 | TBD | §3 |
| 工具产物携带（清单 + hash 校验重建） | TBD | §4；`rebuild-report.json` |
| 跨主机 L1'（导入切片 = 迁移后包） | TBD | §5；`l1-fidelity.txt` |
| 跨主机 L2/L3 保持 | TBD | §5；`levels.txt` |
| **跨主机 L4（本轮主目标）** | TBD | §5；`level-L4.txt` |
| 持久性四路 | TBD | §6 |
| 变异验证（4 项能力） | **成立**（提交前已验证） | §7；`mutation-validation.txt` |
| 全量测试绿（macOS + Mars） | TBD | §8 |
| 预算（≤12 run，cost=0） | TBD | §9 |
| 秘密扫描（包/清单/两侧 HOME） | TBD | §9 |

## 1. 产品改动（crates/evoremote-controller，单 crate）

`src/session_portability.rs`，三个能力全部为纯库函数（不改 Controller 状态机、不动 protocol crate）：

1. **路径引用结构化迁移** `migrate_path_references`：显式 `PathMapping{source_root, target_root}`；对 `messages[]` 每个字符串叶子按 docs/10 §5.5 同口径分类（abs-source/abs-target/abs-other/rel/rel-traversal/bare/url，移植 `analyze_gap1d_paths.py` 的掩码次序与回溯语义），映射命中的源根引用（含 `/tmp`↔`/private/tmp` 别名，最长优先）改写为目标根，其余**逐条结构化记录**：`KeptUnmappedAbsolute` / `KeptAbsoluteTarget` / `KeptRelativeResolvable`（清单命中）/ `KeptRelativeNoArtifact` / `KeptBareAmbiguous` / `KeptTraversal` / `KeptDerivationString`。`info.*` 不改写（opencode import 自身改写 location/projectID，docs/10 §5.5）。**派生关键串不重写**：`state.input.content`、`oldString`、`newString` 是产物重建的逐字节同一性来源，重写会破坏 hash 校验——它们保留原样并显式标注。
2. **导入安全** `ensure_session_is_new`：包内 session id 与目标端既有 id 冲突 → 拒绝（实测 opencode 对重复导入返回 **rc=0 + "Session already exists"** 的静默 no-op——本地演练确认，见 §3）；`validate_subpath`：词法解析，越界（含 PR#4 观察到的多级 `../` 形态）→ `subpath_escapes_root` 拒绝；界内 `..` 允许但计数报告。
3. **工具产物携带**：源端 `build_artifact_manifest`（相对路径 + sha256 + 字节数；**不含内容**；symlink 显式 skip 记录；`opencode.db*` denylist 硬错误；条数/体积上限）→ 目标端 `rebuild_artifacts`：按消息序重放 completed `write`/`edit` 工具状态派生最终内容，**逐条与清单 hash 比对**，一致才写入目标工作区；不可派生（如 shell 创建的文件——状态包按既定策略不含 shell 输出）或 hash 不符 → 显式 `MISSING` + 原因，绝不写入未校验内容；写入后做包含校验（canonicalize 前缀，symlink 重定向 → 回滚）。

安全上限（`PackagePolicy`，untrusted input 的体积/深度上限，AGENTS 规则 15）：包 64MiB / 消息 4096 / 清单条目 4096 / 单产物 16MiB / 重建总量 256MiB / subpath 4KiB。manifest 解析拒绝未知字段（schema_version 门禁）。

驱动 = `examples/session_migrate.rs`（manifest / session-id / import-check / rebuild / subpath 五个子命令；拒绝以 JSON + 退出码 2 输出；库内无业务逻辑重复）。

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

- **session id 冲突**：本地隔离 HOME 导入同一包两次，第二次 opencode 输出 `Session already exists` 且 **exit 0**（静默 no-op——调用方无从感知）。适配器在导入前对照目标端 `session list` 既有 id 集合，命中即 `session_exists` 类型化拒绝（退出码 2），演练见 `local-rehearsal-conflict.txt`。round-7 目标端在导入前对新隔离 HOME 做同检查（预期空集合，不触发）。
- **subpath 穿越**：`validate_subpath("/…/src-b", "../../../../../tmp/evil")` → `subpath_escapes_root` 拒绝（PR#4 形态）；界内 `a/b/../c` → 归一化 `a/c` 且 `traversal_hops=1` 显式报告。目标端在导入前校验预测 subpath（相对 git 根的相对路径），导入后对 opencode 实际写入的 `info.subpath` 复验（越界 → verdict FAIL）。

## 4. 产物重建演练（round-6 包，提交前）

清单 5 条目（README.txt / data/config.json / docs/spec.md / src/handler.py / summary.txt）→ 重放（write×5 + edit×1）→ **5/5 REBUILT**，重建字节与源工作区 sha256 逐条一致（104 bytes 总量）；对照实验：清单 4 条目加入 `shell-made.txt`（`echo` 创建）→ 重放不可派生 → 显式 MISSING（原因 "not derivable from transcript"），其余 3 条仍 REBUILT。hash 不符注入实验：transcript 内容 "A" vs 清单 "B" → MISSING（"does not match manifest"），不写盘。

## 5. round-7 跨主机复跑（协议与判定）

协议 = gap1d（PR#4）/ round-6 逐字节相同的 R1..R4（源端 4 run）与 Q1..Q5、Q8（目标端）；**协议差异（唯一）**：Q6/Q7 探针命令在原 REL/ABS 两段之上新增 `---TGT---` 段（探测迁移后 transcript 实际引用的目标根绝对路径）；原 ABS 段改为 `ABS-SRC-*` 标签保留为跨主机对照组（macOS 路径在 Mars 上不可达，预期全 MISSING，非 L4 判定项）。预算：4 + 8 = **12 run**（= 上限）。

**L4 判定（机械，以工具输出为准，不采信模型叙述）**：Q6、Q7 两轮均 `rel_ok=5 rel_missing=0 abssrc_ok=0 abssrc_missing=5 tgt_ok=5 tgt_missing=0`，且 Q8 read 工具 `status=success` 且返回内容含 `SPEC-KEY-4410`。三项全部满足 → L4 ESTABLISHED；任一不满足 → NOT_ESTABLISHED 并在 docs 记录原因。

**L1' 判定**（迁移后的保真口径，替代 round-6 的零改写口径）：导入切片（按包内消息 id 过滤、`jq -S` 归一化、按 id 排序）与迁移后包逐字节一致（import 不篡改消息）；源包切片 ≠ 导入切片，且差异**恰好等于** `path-migration.json` 枚举的改写（rewritten>0，其余全部有标注记录）。

TBD：本轮实测数字与证据路径。

## 6. 持久性

与 round-6 同口径四路：新进程 CLI list / 新进程 CLI export / HTTP API（隔离 HOME `opencode serve`）/ SQLite schema 级（`verify_gap1d_sqlite.py`，CLI 导出与 API 导出各验一次）+ API≡CLI `jq -S` sha 对比。TBD：实测。

## 7. 变异验证（提交前已完成，`mutation-validation.txt`）

| 变异 | 靶向测试 | 结果 |
|---|---|---|
| 1 路径迁移改写块禁用（`if !derivation` → `if false`） | migration_rewrites… / migration_handles_tmp_alias… | 红 / 红 |
| 2 产物重建 write 重放丢弃 | rebuild_writes… / rebuild_caps_apply | 红 / 红 |
| 3 session id 冲突检查禁用 | duplicate_session_id_is_rejected… | 红 |
| 4 subpath 越界拒绝禁用 | subpath_multi_level_traversal_is_rejected | 红 |

恢复后模块 sha256 与变异前逐字节一致，套件复绿。**语义不弱化锚定**：每条变异都是删除被验证的行为本身，而非削弱断言（AGENTS 规则 4/8）。

## 8. 全量测试

- macOS（rustc 1.100.0）：`cargo test --workspace` = TBD（提交前 43 lib + 10 protocol + 2 doctest 全绿）。
- Mars（rustc 1.97.1，原生 ext4，fresh TMPDIR）：`cargo test --workspace` = TBD（`mars-full-test.txt`）。

## 9. 预算与秘密

- LLM 预算：TBD / 12 run（源 4 + 目标 8），以 `opencode run` 调用为计数单位，`BUDGET-STOP` 未触发；`cost` 唯一值 = TBD。
- provider：`zai-coding`（`@ai-sdk/openai-compatible`，baseURL `{env:ZAI_BASE_URL}`，模型 `glm-5.3-flash`），与 PR#4/docs/10 逐字段相同；key 源端 `/tmp/llm-credentials.env`（0600，仓库外），Mars 端本机 `auth.json`（`key_source=mars-auth-json`），均只以环境变量进进程。
- 秘密扫描（key 值经 stdin 供 grep，不出现在 argv/日志）：状态包 + 清单 + probe facts = TBD 命中；源隔离 HOME = TBD；Mars session-xhost = TBD。

## 10. 边界声明

- 产品代码仅 `crates/evoremote-controller`：`src/session_portability.rs`、`examples/session_migrate.rs`（驱动，位于 crate 目录内，理由：双主机可执行的唯一途径且不新增 crate）、`src/lib.rs`（一行 `pub mod` + 文档段）、`Cargo.toml`/`Cargo.lock`（sha2 依赖，理由：清单内容寻址哈希，纯 Rust、双主机可复现）。`evoremote-protocol` 零改动。
- 状态包策略不变：包 = 导出 JSON（迁移后）+ 清单（路径/hash/字节数）；不含 `opencode.db*`、shell 输出、日志、秘密；重建内容仅来自 transcript（已做秘密扫描），清单本身不含内容字节。
- 已知边界（如实）：路径改写只覆盖「源根子串」形态的绝对引用；相对/裸名引用按标注保留（不改写——它们本就相对目标工作区解析）；token 分类为 ASCII `\w` + 非 ASCII 视作词字符的移植，与 Python 分析器在极端 Unicode 文件名上可能有差异（对比清单以 Python 分析器为准）；适配器当前为库 + 驱动，尚未接入 Controller 审计/状态机（后续 P1 工作）；subpath 校验为词法级（导入后复验实际值补足）。
- 与 docs/10 的口径差异（如实）：L1 在本轮重定义为 L1'（改写后的保真），round-6 的「逐字节零改写」口径不再是目标——那正是本轮要关闭的缺口 ①。

## 11. 复现

```bash
# 源端（macOS，4 run）
cd experiments/p0 && bash ./mars-r7.sh source
# push（包/清单/事实scp + Mars 分支/适配器构建 + 完整性校验）
bash ./mars-r7.sh push
# 目标端（Mars，8 run）
bash ./mars-r7.sh target
# 取证 + 变异验证 + Mars 全量测试
bash ./mars-r7.sh evidence
bash ./mars-r7-mutation.sh
bash ./mars-r7.sh mars-test
python3 ./analyze_gap1d_paths.py --out-dir results/mars-r7/target-out/out \
  --source-dir /tmp/evoremote-p0/mars-r7/src-a \
  --target-dir /tmp/evoremote-p0/mars-r7/target-out/out/../session-xhost/src-b
```

结果目录：`experiments/p0/results/mars-r7/`（`target-out/out` 为 Mars 目标端全部产物；提交前演练产物 `local-rehearsal*.txt`、`mutation-validation.txt`）。
