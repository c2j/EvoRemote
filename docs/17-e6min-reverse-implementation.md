# E6-min 回迁闭环实施与验收记录（反向包消费 / 本地恢复 / 执行权回迁）

- 日期：2026-12-22
- 分支：`c2j/e6min-reverse`（基线 `1eef50d`，含 PR#15 E2 Controller 与 PR#17 E3 Runner；工作树本地提交，不 push）。
- 范围：回迁端最小生产化实现——远端导出的反向包在本机（笔记本）消费、恢复与 hash 校验、本地未提交改动冲突不覆盖与提示、反向迁移 commit 后本地恢复执行权并拒绝旧远端写/凭据重放、正向+回迁完整闭环端到端测试扩展。
- 边界：未修改 EvoBuddy；未改动 E5 正向入口（并行 worker）；`mutation=true` 仍关闭；零 `evoremote-protocol` / eb-kernel wire schema 改动；未改 Controller 既有执行权事务/状态机语义；Mars 离线保持显式 BLOCKED（§6）。
- 测试基线（本轮变更前，docs/16）：`cargo test --workspace` **128 passed / 0 failed / 1 ignored**。
- 本轮容器（Linux bookworm）全量：`cargo test --workspace` **135 passed / 0 failed / 1 ignored**（+7 新增单元测试；既有测试无删改弱化）。
- 本机 macOS 宿主全量：`cargo test --workspace` 命中已知既有 Controller `daemon.rs` macOS `O_NONBLOCK` 缺陷（见 §6.2），未以重跑掩盖，未改 `daemon.rs`；验收全绿证据以容器 Linux 为准。

## 1. 代码交付与职责

| 文件 | 变更 | 内容 |
|---|---|---|
| `crates/evoremote-controller/src/reverse.rs` | 新增（1161 行，含 5 个单元测试） | 反向包类型 `ReverseBundle` 与严格校验 `parse`/`verify`；本地基线 `LocalBaseline` 原子读写；三方（baseline / 本地 / 远端）恢复 `restore_reverse_bundle`；冲突分类、不覆盖语义、结构化报告 `ReverseRestoreReport` 与中文冲突提示 `conflict_prompt`。 |
| `crates/evoremote-controller/src/handback.rs` | 新增（753 行，含 2 个单元测试） | 本地执行权记录 `LocalOwnership`：仅从权威 reverse commit + task 视图推导（`acquire_from_authoritative_views`）；本地 fence 镜像判定 `admit_local_write` / `admit_remote_write` / `admit_remote_credential`；0600 + fsync + rename 原子持久化/加载。 |
| `crates/evoremote-controller/src/lib.rs` | +2 行 | 导出 `pub mod reverse;` 与 `pub mod handback;`。 |
| `crates/evoremote-controller/src/session_portability.rs` | 2 行可见性 | 既有 Unix/非 Unix 两个 `write_contained` 定义由私有改为 `pub(crate)`，供 `reverse.rs` 复用；实现与行为未改（仍为 `openat`/`fstatat`/`renameat` 的 symlink-safe 受限写入）。 |
| `crates/evoremote-runner/tests/e2e.rs` | 扩展现有单测（+305/-1 行） | 既有 `container_e2e_controller_handoff_runner_resume_execute_reverse_bundle` 扩展为正向+回迁完整闭环：远端产物 → 本地校验/冲突提示/干净恢复/hash 一致 → 本地执行权恢复 → 旧远端全部写/凭据重放拒绝 → Controller 重启后持久 fence 仍生效。 |

未新增/修改任何 protocol wire 类型、Controller `execution.rs`、`daemon.rs` 或 EvoBuddy 文件；未改动 `.qoder/`、`.workmux*` 等本地配置。

## 2. 反向包消费与本地恢复（Deliverable 1 / 4）

### 2.1 不受信反向包先校验、后写入

`ReverseBundle::parse(bytes, policy)` 在触碰本地 workspace 前依次校验：

- 总字节数 `max_package_bytes`；`deny_unknown_fields` 与 schema 版本（`schema_version == 1`，未知字段/坏版本拒绝）。
- 非空 `attempt_id`/`migration_id`/`session_id`/`workspace`。
- `quiescent == true`（否则 `bundle_not_quiescent`）；`zero_increment_claim == false`（否则 `bundle_claim_rejected`，不宣称零副作用增量）。
- 路径规范化：拒绝空、NUL、反斜杠、绝对路径、空段、`.`、`..`、非 `Normal` 组件、非规范形态及状态包禁配 `opencode.db*`（`bundle_path_unsafe`）。
- 条目数/单文件/总字节上限；`files` 与 `artifacts` 键集合双向一致（`bundle_files_artifacts_mismatch`）；artifact hash 必须为 `sha256:` + 64 hex。
- 每文件内容重新计算 sha256 并与 `artifacts[path]` 比对（`bundle_artifact_hash_mismatch`）。
- 对 `artifacts` 按路径排序重建规范摘要（`path \\0 sha256:<hex> \\n` 后取 sha256），必须等于 `workspace_digest`（`bundle_workspace_digest_mismatch`）。

任一校验失败直接返回错误，不创建/覆盖任何本地文件（回归：`reverse_restore_rejects_tampered_and_unsafe_bundles_without_writing`、`reverse_bundle_restore_verifies_hashes_and_writes_clean_workspace` 后半段；e2e 篡改反向包检查）。

### 2.2 三方恢复与冲突不覆盖

`restore_reverse_bundle(bundle_bytes, workspace, baseline, policy)` 在完整校验后按 baseline（上次结束状态）与当前本地文件分类：

| 情形 | 结果 |
|---|---|
| 本地缺失、baseline 无记录 | 创建（`Plan::Create`） |
| 本地缺失、baseline 有记录 | 冲突 `local_deleted_remote_present`，不写 |
| 本地与远端 hash 相同 | 不写（`Unchanged`），记录进 baseline |
| 本地不同、无 baseline | 冲突 `local_untracked_differs`，保留本地 |
| 本地 == baseline、远端不同 | 更新（`Update`） |
| 本地 != baseline、远端 == baseline | 保留本地（`KeptLocal`，`local_modified_remote_unchanged`） |
| 本地与远端都偏离 baseline | 冲突 `local_modified_remote_modified`，保留本地 |
| 本地路径为 symlink / 非普通文件 / 父组件非真实目录 | 冲突 `local_entry_unsupported`，不改动 |

- Create/Update 经 `write_contained` 写入，写后重新读取并校验 `sha256 == remote_sha256`，失败报 `write_verification_failed`。
- 冲突条目永不写入，`local_preserved=true`，本地内容保持逐字节不变；本地文件本身为 symlink 时目标文件也不被改动（回归：`reverse_restore_refuses_symlink_destination_and_preserves_target`）。
- 返回 `ReverseRestoreReport`：`status`（`clean` / `conflicts_present`）、`verified_files`、`applied[]`（created/updated/unchanged + sha256 + bytes）、`kept_local[]`、`conflicts[]`（path/kind/local_sha256/remote_sha256/baseline_sha256/local_preserved/message）、`conflict_prompt`。
- 结构化输出：`report.to_json()` 直接输出可复制的 JSON；人读提示 `conflict_prompt` 为中文多行文本：`回迁冲突提示：发现 N 个冲突文件，本地改动未被覆盖：\n- <path>（<kind>）：已保留本地文件，未覆盖远端回迁版本\n请先人工处理冲突文件后再重新执行回迁；其余无冲突文件已通过 hash 校验恢复。`
- `LocalBaseline` 持久化：`<state_dir>/reverse-handback/local-baseline.json`；目录 0700、临时文件 `create_new` 0600 + `sync_all` + `rename` + 目录 fsync，失败清理临时文件；加载校验 schema/路径/hash。
- 回归：`reverse_restore_conflict_keeps_local_changes_and_emits_prompt`（含结构化 JSON 断言）、`reverse_restore_three_way_applies_safe_changes_and_flags_both_modified`。

## 3. 执行权回迁与本地 fence 镜像（Deliverable 2）

Controller 侧 E2 执行权事务（`source_release` 持久 fence 远端 epoch → `commit` 新 epoch 切 `local_runner` 并保留旧 epoch fence）未修改；本模块消费其权威视图并在本机落执行权与 fence 镜像：

- `LocalOwnership::acquire_from_authoritative_views(migration_response, task_response)` 仅在全部一致时成功：方向 `reverse`、phase `committed`、owner `local_runner` 且与迁移 target 绑定一致、`owner.execution_epoch == owner_epoch`、`source_owner` 为 `remote_runner`、`source_release` 绑定该远端 runner 与 epoch、commit `old_epoch == 远端 epoch` 且 `new_epoch == old_epoch + 1 == owner_epoch`、`commit.new_owner` 与 owner 一致、task phase committed 且 `latest_migration_id`/`task_id`/`execution_epoch`/`owner` 一致、task `active_fenced_epochs` 去重排序后**包含旧远端 epoch**且**不包含新本地 owner epoch**。不一致分别返回 `handback_wrong_direction` / `handback_not_committed` / `handback_owner_not_local` / `handback_epoch_mismatch` / `handback_remote_epoch_not_fenced`。
- 持久化：`<state_dir>/reverse-handback/local-ownership.json`，与 baseline 同款 0700/0600/fsync/rename 原子写；加载损坏报 `local_ownership_corrupt`。
- 本地写准入：`admit_local_write(runner_id, attempt_id, epoch)` 仅允许 `owner_epoch` 且 runner/attempt 精确匹配；旧 epoch 返回 `epoch_fenced`，错误绑定返回 `attempt_mismatch`。
- 旧远端写拒绝：`admit_remote_write` 对所有远端写均拒绝（不存在本地所有权下的远端写）；旧 epoch/上一远端 runner/attempt 明确返回 `epoch_fenced`，其余 `remote_write_denied`。
- 旧远端凭据拒绝：`admit_remote_credential` 对已消费凭据返回 `credential_replayed`；旧/fenced epoch、上一远端 runner 或本迁移凭据返回 `epoch_fenced`；其余 `remote_write_denied`。
- 回归：`handback_acquires_local_ownership_and_rejects_old_remote_replays`、`handback_rejects_inconsistent_authoritative_views`。
- 说明：本地 `LocalOwnership` 判定为确定性纯返回码，不新增本地审计文件；Controller 侧旧 epoch 派发/启动/事件/取消/凭据拒绝由 E2 既有审计落盘，闭环测试逐项断言。

## 4. 正向+回迁完整闭环与旧 epoch fence（Deliverable 3）

测试：`crates/evoremote-runner/tests/e2e.rs::container_e2e_controller_handoff_runner_resume_execute_reverse_bundle`（真实进程内 Controller daemon + Runner，REAL loopback HTTP）。

在既有正向交接→Runner 恢复执行→反向迁移 commit→旧 epoch dispatch/claim 拒绝的基础上，扩展断言：

1. **旧 epoch 其余写路径全部拒绝**：旧 epoch 2 的 `ack_start`（使用正向迁移 start intent）、`report_event`（`old_epoch_remote_event`）、`report_cancel_status` 均返回 409 `epoch_fenced`；旧事件不出现在任务事件流；Controller 审计包含 dispatch/claim_start/ack_start/report_event/report_cancel_status 的 `rejected:epoch_fenced`。
2. **旧凭据重放拒绝**：用新幂等键重放正向 `ready_credential` 与反向 `ready_credential`，均返回 409 `credential_replayed`。
3. **本地反向包消费**（远端产物 → 本地恢复）：
   - 篡改 `files.result.txt` 的反向包被拒绝 `bundle_artifact_hash_mismatch`，本地文件与 workspace 无任何写入；
   - 本地已有未提交 `result.txt` 时恢复返回 `ConflictsPresent`、`verified_files=3`、冲突 `result.txt`/`local_untracked_differs`/`local_preserved=true`，中文提示包含路径与“未被覆盖”，本地内容保持原文，`prebuilt.txt` 按远端恢复；
   - 删除本地冲突文件后重新恢复为 `Clean`、无冲突/无提示，逐个文件 sha256 与反向包 `artifacts` 完全一致，`result.txt` 内容为远端执行产物 `result-payload\nterminal-line\n`；baseline 保存后可重新加载相等。
4. **本地执行权恢复**：读取真实 `GET /v1/migrations/rv-e2e-mig` 与 `GET /v1/tasks/{id}` 响应，`LocalOwnership::acquire_from_authoritative_views` 成功得到 `owner_kind=local_runner`、`owner_epoch=3`、`previous_remote_epoch=2`、`active_fenced_epochs=[1,2]`；持久化/重载一致；本地 epoch 3 写准入成功；旧远端 `(target_runner, target_attempt, 2)` 准入返回 `epoch_fenced`；已消费正向凭据重放返回 `credential_replayed`。
5. **Controller 重启持久 fence**：`drop(runner); drop(daemon)` 后在同一数据目录重新 `env.start()`：旧 runner token 返回 401 `runner_credential_rejected`；重新注册得到不同 token；旧 epoch 2 dispatch 与 reverse claim 仍 409 `epoch_fenced`；任务仍为 `execution_epoch=3`、`active_fenced_epochs=[1,2]`；正/反向已消费凭据重放仍 409 `credential_replayed`；本地 `LocalOwnership` 重载后仍拒绝旧远端 epoch 2 写且准入本地 epoch 3。
6. **既有 Runner 重启旧 epoch 拒绝**（未改测试，随全量复跑通过）：`crates/evoremote-runner/tests/epoch_fence.rs` 覆盖反向 commit 后重启 Runner 重放 epoch 2 被拒并落 `start_claim rejected:epoch_fenced`，旧 epoch 副作用被拒并锁存本地冻结。

## 5. 变异验证（`mutation ≥2`，全部已回退）

对新增实现注入 3 个变异并运行 `cargo test -p evoremote-runner --test e2e`，每次均失败（退出码 101），随后按备份恢复并用 `cmp` 确认逐字节还原：

| 变异 | 注入位置 | 预期被捕获 | 实测失败 |
|---|---|---|---|
| M1 冲突覆盖本地 | `reverse.rs::restore_reverse_bundle`：`local_untracked_differs` 分支由 `Plan::Conflict` 改为 `Plan::Update`（覆盖本地） | 冲突不覆盖语义 | `e2e.rs:369`：`left: Clean` / `right: ConflictsPresent`，测试 FAILED（0 passed; 1 failed） |
| M2 跳过内容 hash 校验 | `reverse.rs::ReverseBundle::verify`：`if actual != *expected_hash` 改为 `if false && actual != *expected_hash` | 反向包产物 hash 一致性 | `e2e.rs:355`：`tampered bundle must be rejected` 失败，测试 FAILED（0 passed; 1 failed） |
| M3 放行旧远端 fenced 写 | `handback.rs::LocalOwnership::admit_remote_write`：对 `is_epoch_fenced(epoch)` 提前 `return Ok(())` | 执行权回迁后旧远端写拒绝 | `e2e.rs:447`：`called Result::unwrap_err() on an Ok value`，测试 FAILED（0 passed; 1 failed） |

回退后重新运行：控制器 lib 62 passed/0 failed/1 ignored；Runner e2e 1 passed；容器全量 135 passed/0 failed/1 ignored（§6.1）。

## 6. 测试事实、宿主既有缺陷与 Mars 阻塞

### 6.1 容器（Linux bookworm，验收基据）

命令：

```bash
docker run --rm -v "$PWD":/work:ro -w /work \
  -e CARGO_TARGET_DIR=/tmp/evoremote-target \
  evoremote-rust:bookworm cargo test --workspace
```

结果：退出码 0；**135 passed / 0 failed / 1 ignored**：

| 套件 | 结果 |
|---|---|
| `evoremote-controller` lib | 62 passed / 1 ignored（原 55 + 新增 reverse 5 + handback 2；既有 ignored 保留） |
| `evoremote-controller` `tests/e2_controller.rs` | 23 passed |
| `evoremote-protocol` lib | 10 passed |
| `evoremote-runner` 集成测试 | 38 passed（e2e 1、epoch_fence 1、freeze_reconcile 2、lifecycle 6、runtime_and_lock 6、runtime_faults 5、security_and_bounds 7、stop_boundary 4、terminal_tree 3、unknown_effect 3） |
| doc-tests | 2 passed |

相对基线 128 passed/1 ignored 仅增加 7 个测试；既有测试未删除、未弱化。

### 6.2 宿主（macOS）事实

宿主 `cargo test --workspace` 退出码 101：controller lib 62 passed/1 ignored 通过；`tests/e2_controller.rs` 22 passed / 1 failed，失败项为既有 `failure_semantic_commit_reply_lost_resolves_by_authoritative_get_and_keeps_fence`，响应 `400 bad_request` `"read failed: Resource temporarily unavailable (os error 35)"`。根因与 docs/16 §6.2 已定位的既有 Controller `daemon.rs` macOS `O_NONBLOCK` accept 继承缺陷一致（`daemon.rs` 在 listener `set_nonblocking(true)` 后未清除 accepted stream 的非阻塞标志；Linux accept 不继承，故容器全绿）。本分支 diff 未改 `daemon.rs` 或 `e2_controller.rs`；按项目边界不混入无关修复，原样保留并报告。未以重复运行掩盖该失败，不声称 macOS 全量全绿。

### 6.3 Mars 阻塞标注与等价范围（保留）

**Mars 未执行（BLOCKED）**：本环境无法访问 Mars 主机/远端环境，未做 Mars 真机、跨主机或 VM/宿主机编排重启验证，不声称 Mars 通过。按授权使用本地 Docker 容器（Linux bookworm）做 Controller+Runner+回迁闭环替代验证。

| 验证维度 | 本机 / Docker 容器覆盖 | 与 Mars 的等价范围 | 边界/不等价项 |
|---|---|---|---|
| 反向包远端→本地恢复、hash 校验、冲突不覆盖与提示 | 单元测试 5 项 + 容器端到端 e2e 通过 | 同一 Rust 源码；本地文件系统/原子写入语义 | 真实笔记本 UI/工作区集成未做；Mars 跨主机传输未验证 |
| 执行权回迁（source-release fence → commit → 本地 ownership → 旧远端拒绝） | 单元测试 2 项 + E2 既有 23 项 + 容器 e2e（真实 daemon HTTP）通过 | 同一 E2 权威事务/持久化逻辑与测试语义 | Mars 跨机权威存储/真实网络未验证 |
| 重启持久 fence | e2e 覆盖 daemon in-process shutdown/restart 同一数据目录（旧 token 401、重注册新 token、旧 epoch dispatch/claim 409、凭据重放 409、本地 ownership 重载）；既有 `epoch_fence.rs` 覆盖 Runner 重启旧 epoch 拒绝 | 进程级重启 + 卷持久化语义（原子 rename/fsync） | **未做 OS `kill -9` 守护进程/整机重启探针**；**Mars 服务器级重启（容器级整机重启或 VM 快照恢复）未执行，按 docs/14 缺口 6 显式 BLOCKED**：阻塞条件=无法访问 Mars 且本任务未提供进程级 kill -9 编排；解锁路径=Mars 可编排重启/VM 快照环境就绪后补三形态重启探针 |
| 冲突提示 UX | 结构化 `ReverseRestoreReport::to_json()` + 中文 `conflict_prompt` 文本，单元与 e2e 断言 | 可复制文本/JSON 语义 | 未接 GUI 交互；交互式合并/重试不在最小实现范围 |
| 正向+回迁闭环 | 既有 `container_e2e_...reverse_bundle` 扩展并通过（真实 Controller daemon + Runner + fake ACP agent） | 同一控制面/执行面代码路径 | 未与真实 ACP agent（OpenCode/EvoBuddy 插件）联调；E5 正向一键入口不在本任务 |
| 跨主机/多机部署 | 未覆盖 | — | Mars-only，待补 |

## 7. 验收项对照

| 验收项 | 证据 | 状态 |
|---|---|---|
| 回迁端到端：远端产物 → 本地恢复 → hash 一致 → 冲突提示（变异 ≥2） | §2/§4 e2e + 5 项 reverse 单元测试；M1/M2/M3 三项变异红（§5） | 通过（容器；宿主见 §6.2） |
| 执行权回迁：远端 fence 释放 → 本地恢复 → 旧远端重放拒绝 | §3 + 2 项 handback 单元测试；e2e 旧 epoch ack/event/cancel/dispatch/claim 409、正反向凭据重放 409、本地 `admit_remote_write`/`admit_remote_credential` 拒绝 + M3 变异红 | 通过 |
| 正向+回迁完整闭环测试扩展（基于 `container_e2e` 先例） | `e2e.rs` 单测扩展（正向执行→反向包→Controller 反向迁移→本地恢复/冲突/ownership→旧 epoch/凭据拒绝→daemon 重启） | 通过（容器） |
| `cargo test --workspace` 全绿（只增不减） | 容器 **135 passed / 0 failed / 1 ignored**（基线 128/0/1）；宿主命中既有 macOS `O_NONBLOCK` 缺陷（§6.2） | 容器通过；宿主如实记录既有限制 |
| `git status` 干净、不 push | 本地提交后 `git status` 干净；未 push；无 `.qoder/` 等本地配置入库 | 待提交后复核（见交付报告） |

## 8. 未验证/诚实边界

- 未修改 EvoBuddy，未做 eb-kernel 对照路径变更（本任务未引入新的 eb-kernel 对应路径；沿用的 E2 执行权事务对照结论见 docs/15）。
- 未接入真实 ACP agent/OpenCode；e2e 使用既有 fake ACP agent 执行文件写入与终端命令，产出真实 `result.txt` 产物。
- 未实现本地 GUI 冲突对话框；按任务“最小实现”提供可复制中文提示与结构化 JSON。
- 未做进程级 `kill -9` 守护进程/整机重启与 Mars 服务器级重启；按 docs/14 缺口 6 三形态要求仍显式 BLOCKED（§6.3），不静默降级。
- 宿主 macOS 全量未全绿（既有 Controller `daemon.rs` 缺陷，非本 diff 引入）；容器 Linux 全量全绿作为验收基据。
