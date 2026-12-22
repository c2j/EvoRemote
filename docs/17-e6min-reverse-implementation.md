# E6-min 回迁闭环实施与验收记录（反向包消费 / 本地恢复 / 执行权回迁）

- 日期：2026-12-22
- 分支：`c2j/e6min-reverse`（基线 `1eef50d`，含 PR#15 E2 Controller 与 PR#17 E3 Runner；工作树本地提交，不 push）。
- 范围：回迁端最小生产化实现——远端导出的反向包在本机（笔记本）消费、恢复与 hash 校验、本地未提交改动冲突不覆盖与提示、反向迁移 commit 后本地恢复执行权并拒绝旧远端写/凭据重放、正向+回迁完整闭环端到端测试扩展。
- 边界：未修改 EvoBuddy；未改动 E5 正向入口（并行 worker）；`mutation=true` 仍关闭；零 `evoremote-protocol` / eb-kernel wire schema 改动；未改 Controller 既有执行权事务/状态机语义；Mars 离线保持显式 BLOCKED（§6）。
- 测试基线（本轮变更前，docs/16）：`cargo test --workspace` **128 passed / 0 failed / 1 ignored**。
- 初轮容器（Linux bookworm）全量：`cargo test --workspace` **135 passed / 0 failed / 1 ignored**（+7 新增单元测试）。
- 19-r1 复核修复后容器全量：`cargo test --workspace` **139 passed / 0 failed / 1 ignored**（累计 +11 新增单元测试：reverse 8 + handback 3；既有测试无删改弱化）。
- macOS daemon `O_NONBLOCK` 修复轮容器全量：`cargo test --workspace` **140 passed / 0 failed / 1 ignored**（既有 139 全通过 + 新增 1 项 macOS 回归探针；既有测试无删改弱化）。
- 本机 macOS 宿主全量（修复 `daemon.rs` 后）：`cargo test --workspace` 连续 4 轮均退出码 0、**140 passed / 0 failed / 1 ignored**（含三个受影响测试与新增探针）；修复前同机复现 400 `bad_request` `"read failed: Resource temporarily unavailable (os error 35)"`（§6.2/§10）。

## 1. 代码交付与职责

| 文件 | 变更 | 内容 |
|---|---|---|
| `crates/evoremote-controller/src/reverse.rs` | 新增（1484 行，含 8 个单元测试） | 反向包类型 `ReverseBundle` 与严格校验 `parse`/`verify`；带 `BaselineScope` 身份封套的本地基线 `LocalBaseline` 原子读写（schema 2）；三方（baseline / 本地 / 远端）恢复 `restore_reverse_bundle`；冲突分类、不覆盖语义、结构化报告 `ReverseRestoreReport` 与中文冲突提示 `conflict_prompt`。 |
| `crates/evoremote-controller/src/handback.rs` | 新增（817 行，含 3 个单元测试） | 本地执行权记录 `LocalOwnership`：仅从权威 reverse commit + task 视图推导（`acquire_from_authoritative_views`，含 `commit.old_owner` 交叉校验）；本地 fence 镜像判定 `admit_local_write` / `admit_remote_write` / `admit_remote_credential`；0600 + fsync + rename + 父目录 fsync（错误传播）原子持久化/加载。 |
| `crates/evoremote-controller/src/lib.rs` | +2 行 | 导出 `pub mod reverse;` 与 `pub mod handback;`。 |
| `crates/evoremote-controller/src/session_portability.rs` | 2 行可见性 | 既有 Unix/非 Unix 两个 `write_contained` 定义由私有改为 `pub(crate)`，供 `reverse.rs` 复用；实现与行为未改（仍为 `openat`/`fstatat`/`renameat` 的 symlink-safe 受限写入）。 |
| `crates/evoremote-runner/tests/e2e.rs` | 扩展现有单测（初轮 +305/-1 行；复核轮 +14/-2 行） | 既有 `container_e2e_controller_handoff_runner_resume_execute_reverse_bundle` 扩展为正向+回迁完整闭环：远端产物 → 本地校验/冲突提示/干净恢复/hash 一致 → 跨 handback 的过期 baseline 拒绝 → 本地执行权恢复 → 旧远端全部写/凭据重放拒绝 → Controller 重启后持久 fence 仍生效。 |
| `crates/evoremote-controller/src/daemon.rs` | +5 行（macOS daemon 修复轮） | accept 后对已连接 stream 执行 `set_nonblocking(false)` 清除 BSD/macOS 从 listener 继承的 `O_NONBLOCK`，失败则丢弃连接；§10。 |
| `crates/evoremote-controller/tests/e2_controller.rs` | +46 行（macOS daemon 修复轮） | 新增回归探针 `daemon_accepts_delayed_requests_without_inheriting_nonblocking`；§10。 |

未新增/修改任何 protocol wire 类型、Controller `execution.rs` 或 EvoBuddy 文件；macOS daemon 修复轮仅修改 `daemon.rs` 的 accept 后阻塞化与 `e2_controller.rs` 探针（§10）；未改动 `.qoder/`、`.workmux*` 等本地配置。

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
- `LocalBaseline` 持久化：`<state_dir>/reverse-handback/local-baseline.json`；`schema_version=2`，携带 `BaselineScope` 身份封套（`migration_id` / `attempt_id` / `execution_epoch` / `session_id` / `session_package_path` / `remote_workspace` / 规范化绝对路径 `local_workspace`）。首次恢复的空 baseline 由 `restore_reverse_bundle` 采纳已验证反向包的身份与当前 workspace；持久化与加载要求 scope 存在且完整（缺失报 `baseline_scope_missing`），恢复时 scope 与当前包/本机 workspace 任一字段不一致报 `baseline_scope_mismatch`，在写入任何文件前拒绝。目录 0700、临时文件 `create_new` 0600 + `sync_all` + rename 前失败注入点 + `rename` + 父目录 `open`/`sync_all` 错误传播；失败清理临时文件并保留旧 baseline。加载校验 schema/路径/hash/scope。
- 回归：`reverse_restore_conflict_keeps_local_changes_and_emits_prompt`（含结构化 JSON 断言）、`reverse_restore_three_way_applies_safe_changes_and_flags_both_modified`、`baseline_save_failure_before_rename_preserves_previous_and_cleans_temp`（rename 前失败注入：旧 baseline 仍可加载且不变、失败候选不可见、目录无 `.tmp` 残留）、`baseline_save_propagates_directory_sync_failure`、`reverse_restore_rejects_baseline_scope_mismatch`（逐字段篡改包身份/本机 workspace、未绑定 scope 的非空及持久化 baseline 均拒绝）。

## 3. 执行权回迁与本地 fence 镜像（Deliverable 2）

Controller 侧 E2 执行权事务（`source_release` 持久 fence 远端 epoch → `commit` 新 epoch 切 `local_runner` 并保留旧 epoch fence）未修改；本模块消费其权威视图并在本机落执行权与 fence 镜像：

- `LocalOwnership::acquire_from_authoritative_views(migration_response, task_response)` 仅在全部一致时成功：方向 `reverse`、phase `committed`、owner `local_runner` 且与迁移 target 绑定一致、`owner.execution_epoch == owner_epoch`、`source_owner` 为 `remote_runner`、`source_release` 绑定该远端 runner 与 epoch、commit `old_epoch == 远端 epoch` 且 `new_epoch == old_epoch + 1 == owner_epoch`、`commit.old_owner` 与 `source_owner` 逐字段一致（`kind=remote_runner`、`runner_id`、`attempt_id`、`execution_epoch`）、`commit.new_owner` 与 owner 一致、task phase committed 且 `latest_migration_id`/`task_id`/`execution_epoch`/`owner` 一致、task `active_fenced_epochs` 去重排序后**包含旧远端 epoch**且**不包含新本地 owner epoch**。不一致分别返回 `handback_wrong_direction` / `handback_not_committed` / `handback_owner_not_local` / `handback_epoch_mismatch` / `handback_remote_epoch_not_fenced`。
- 持久化：`<state_dir>/reverse-handback/local-ownership.json`，与 baseline 同款 0700/0600/fsync/rename 原子写，父目录 `open`/`sync_all` 错误同样传播为 `io` 错误；加载损坏报 `local_ownership_corrupt`。
- 回归：`handback_acquires_local_ownership_and_rejects_old_remote_replays`、`handback_rejects_inconsistent_authoritative_views`（新增 `commit.old_owner` 四字段篡改逐项拒绝）、`handback_save_propagates_directory_sync_failure`。
- 本地写准入：`admit_local_write(runner_id, attempt_id, epoch)` 仅允许 `owner_epoch` 且 runner/attempt 精确匹配；旧 epoch 返回 `epoch_fenced`，错误绑定返回 `attempt_mismatch`。
- 旧远端写拒绝：`admit_remote_write` 对所有远端写均拒绝（不存在本地所有权下的远端写）；旧 epoch/上一远端 runner/attempt 明确返回 `epoch_fenced`，其余 `remote_write_denied`。
- 旧远端凭据拒绝：`admit_remote_credential` 对已消费凭据返回 `credential_replayed`；旧/fenced epoch、上一远端 runner 或本迁移凭据返回 `epoch_fenced`；其余 `remote_write_denied`。
- 说明：本地 `LocalOwnership` 判定为确定性纯返回码，不新增本地审计文件；Controller 侧旧 epoch 派发/启动/事件/取消/凭据拒绝由 E2 既有审计落盘，闭环测试逐项断言。

## 4. 正向+回迁完整闭环与旧 epoch fence（Deliverable 3）

测试：`crates/evoremote-runner/tests/e2e.rs::container_e2e_controller_handoff_runner_resume_execute_reverse_bundle`（真实进程内 Controller daemon + Runner，REAL loopback HTTP）。

在既有正向交接→Runner 恢复执行→反向迁移 commit→旧 epoch dispatch/claim 拒绝的基础上，扩展断言：

1. **旧 epoch 其余写路径全部拒绝**：旧 epoch 2 的 `ack_start`（使用正向迁移 start intent）、`report_event`（`old_epoch_remote_event`）、`report_cancel_status` 均返回 409 `epoch_fenced`；旧事件不出现在任务事件流；Controller 审计包含 dispatch/claim_start/ack_start/report_event/report_cancel_status 的 `rejected:epoch_fenced`。
2. **旧凭据重放拒绝**：用新幂等键重放正向 `ready_credential` 与反向 `ready_credential`，均返回 409 `credential_replayed`。
3. **本地反向包消费**（远端产物 → 本地恢复）：
   - 篡改 `files.result.txt` 的反向包被拒绝 `bundle_artifact_hash_mismatch`，本地文件与 workspace 无任何写入；
   - 本地已有未提交 `result.txt` 时恢复返回 `ConflictsPresent`、`verified_files=3`、冲突 `result.txt`/`local_untracked_differs`/`local_preserved=true`，中文提示包含路径与“未被覆盖”，本地内容保持原文，`prebuilt.txt` 按远端恢复；
   - 删除本地冲突文件后重新恢复为 `Clean`、无冲突/无提示，逐个文件 sha256 与反向包 `artifacts` 完全一致，`result.txt` 内容为远端执行产物 `result-payload\nterminal-line\n`；baseline 保存后可重新加载相等；用该持久化 baseline 恢复另一 `migration_id` 的反向包被 `baseline_scope_mismatch` 拒绝，本地文件保持原恢复内容。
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
| M4 忽略 rename 前持久化失败 | `reverse.rs::LocalBaseline::save_with`：`before_rename()?;` 改为 `let _ = before_rename();`（吞掉注入失败继续 rename） | P2 失败注入回归（错误必须传播、旧 baseline 保留） | `cargo test -p evoremote-controller --lib baseline_save_failure_before_rename_preserves_previous_and_cleans_temp` 失败：`called Result::unwrap_err() on an Ok value: ()`（0 passed; 1 failed，退出码 101） |
| M5 跳过失败后的临时文件清理 | `reverse.rs::LocalBaseline::save_with`：清空 `if result.is_err() { let _ = std::fs::remove_file(&tmp); }` 分支 | P2 失败注入回归（无部分 `.tmp` 残留） | 同一测试失败：`left: [".local-baseline.json.baseline_….tmp", "local-baseline.json"]` / `right: ["local-baseline.json"]`（0 passed; 1 failed，退出码 101） |

M1–M3 回退后重新运行：控制器 lib 62 passed/0 failed/1 ignored；Runner e2e 1 passed；容器全量 135 passed/0 failed/1 ignored（§6.1）。M4/M5 均按备份恢复并用 `cmp` 确认逐字节一致，随后该回归重新通过（红→绿），再运行复核轮容器全量 139 passed/0 failed/1 ignored。

## 6. 测试事实、宿主既有缺陷与 Mars 阻塞

### 6.1 容器（Linux bookworm，验收基据）

命令：

```bash
docker run --rm -v "$PWD":/work:ro -w /work \
  -e CARGO_TARGET_DIR=/tmp/evoremote-target \
  evoremote-rust:bookworm cargo test --workspace
```

结果：退出码 0；复核轮 **139 passed / 0 failed / 1 ignored**，macOS daemon 修复轮 **140 passed / 0 failed / 1 ignored**（初轮 135 passed / 0 failed / 1 ignored）：

| 套件 | 结果 |
|---|---|
| `evoremote-controller` lib | 66 passed / 1 ignored（原 55 + reverse 8 + handback 3；复核轮新增 4 项；既有 ignored 保留） |
| `evoremote-controller` `tests/e2_controller.rs` | 24 passed（既有 23 + macOS `O_NONBLOCK` 回归探针 1） |
| `evoremote-protocol` lib | 10 passed |
| `evoremote-runner` 集成测试 | 38 passed（e2e 1、epoch_fence 1、freeze_reconcile 2、lifecycle 6、runtime_and_lock 6、runtime_faults 5、security_and_bounds 7、stop_boundary 4、terminal_tree 3、unknown_effect 3） |
| doc-tests | 2 passed |

相对基线 128 passed/1 ignored 累计增加 12 个测试（初轮 7 + 复核轮 4 + macOS daemon 探针 1）；既有测试未删除、未弱化。

### 6.2 宿主（macOS）事实

**修复前（macOS）复现与现场**：`cargo test -p evoremote-controller --test e2_controller` 第 1 轮失败 `failure_semantic_commit_abort_race_single_winner_and_audited_loser`，断言输出响应 `400` `body={"code":"bad_request","message":"read body failed: Resource temporarily unavailable (os error 35)",...}`（`EAGAIN` 35，非新逻辑竞态）；新增延迟请求探针在未修复 daemon 上同样得到 `HTTP/1.1 400 Bad Request` 与 `"read failed: Resource temporarily unavailable (os error 35)"`，证明是既有 `daemon.rs` accept 继承 `O_NONBLOCK` 经新测试 HTTP 路径暴露。根因：listener `set_nonblocking(true)` 后 macOS/BSD 上 accept 的 socket 继承 `O_NONBLOCK`，`handle_connection`/`read_request` 未清除，客户端字节未到时的阻塞式 `read` 返回 `EAGAIN` 并被映射成 400；Linux accept 不继承，故容器稳定全绿。

**修复与验证**：`daemon.rs` 在 accept 后调用 `stream.set_nonblocking(false)`（失败则 `continue` 丢弃连接）；新增回归探针 `daemon_accepts_delayed_requests_without_inheriting_nonblocking` 修复前红、修复后绿（§10）。修复后本机 `cargo test --workspace` 连续 4 轮均退出码 0、**140 passed / 0 failed / 1 ignored**，三个受影响测试（`approvals_reject_stale_expired_and_unknown_answers_and_are_audited`、`acceptance_5_controller_restart_rejects_old_credentials_and_prevents_second_writer`、`four_failure_semantics_produce_unique_deterministic_protocol_results`）每轮均通过；容器 Linux 全量同为 140/0/1。

### 6.3 Mars 阻塞标注与等价范围（保留）

**Mars 未执行（BLOCKED）**：本环境无法访问 Mars 主机/远端环境，未做 Mars 真机、跨主机或 VM/宿主机编排重启验证，不声称 Mars 通过。按授权使用本地 Docker 容器（Linux bookworm）做 Controller+Runner+回迁闭环替代验证。

| 验证维度 | 本机 / Docker 容器覆盖 | 与 Mars 的等价范围 | 边界/不等价项 |
|---|---|---|---|
| 反向包远端→本地恢复、hash 校验、冲突不覆盖与提示 | 单元测试 8 项 + 容器端到端 e2e 通过 | 同一 Rust 源码；本地文件系统/原子写入语义 | 真实笔记本 UI/工作区集成未做；Mars 跨主机传输未验证 |
| 执行权回迁（source-release fence → commit → 本地 ownership → 旧远端拒绝） | 单元测试 3 项 + E2 既有 23 项 + 容器 e2e（真实 daemon HTTP）通过 | 同一 E2 权威事务/持久化逻辑与测试语义 | Mars 跨机权威存储/真实网络未验证 |
| baseline 持久化失败注入 / scope 绑定 / 父目录 fsync 错误传播 | 单元回归 4 项 + e2e 过期 baseline 拒绝 + M4/M5 变异红 + 全量 140/0/1 | 同一持久化与校验路径 | 未做真实断电/文件系统故障注入（仅确定性注入点与变异） |
| macOS daemon accepted stream 非阻塞继承修复（issue #18） | 宿主延迟请求探针红→绿 + 宿主全量 4 轮 0 失败 + 容器 140/0/1 | 同一 daemon HTTP accept/read 路径；macOS 实际继承态复现 | Linux accept 不继承 `O_NONBLOCK`，容器不触发该缺陷；探针在 Linux 仍验证延迟请求成功 |
| 重启持久 fence | e2e 覆盖 daemon in-process shutdown/restart 同一数据目录（旧 token 401、重注册新 token、旧 epoch dispatch/claim 409、凭据重放 409、本地 ownership 重载）；既有 `epoch_fence.rs` 覆盖 Runner 重启旧 epoch 拒绝 | 进程级重启 + 卷持久化语义（原子 rename/fsync） | **未做 OS `kill -9` 守护进程/整机重启探针**；**Mars 服务器级重启（容器级整机重启或 VM 快照恢复）未执行，按 docs/14 缺口 6 显式 BLOCKED**：阻塞条件=无法访问 Mars 且本任务未提供进程级 kill -9 编排；解锁路径=Mars 可编排重启/VM 快照环境就绪后补三形态重启探针 |
| 冲突提示 UX | 结构化 `ReverseRestoreReport::to_json()` + 中文 `conflict_prompt` 文本，单元与 e2e 断言 | 可复制文本/JSON 语义 | 未接 GUI 交互；交互式合并/重试不在最小实现范围 |
| 正向+回迁闭环 | 既有 `container_e2e_...reverse_bundle` 扩展并通过（真实 Controller daemon + Runner + fake ACP agent） | 同一控制面/执行面代码路径 | 未与真实 ACP agent（OpenCode/EvoBuddy 插件）联调；E5 正向一键入口不在本任务 |
| 跨主机/多机部署 | 未覆盖 | — | Mars-only，待补 |

## 7. 验收项对照

| 验收项 | 证据 | 状态 |
|---|---|---|
| 回迁端到端：远端产物 → 本地恢复 → hash 一致 → 冲突提示（变异 ≥2） | §2/§4 e2e + 8 项 reverse 单元测试；M1/M2/M3/M4/M5 五项变异红（§5） | 通过（容器；宿主见 §6.2） |
| 执行权回迁：远端 fence 释放 → 本地恢复 → 旧远端重放拒绝 | §3 + 3 项 handback 单元测试；e2e 旧 epoch ack/event/cancel/dispatch/claim 409、正反向凭据重放 409、本地 `admit_remote_write`/`admit_remote_credential` 拒绝 + M3 变异红 | 通过 |
| 正向+回迁完整闭环测试扩展（基于 `container_e2e` 先例） | `e2e.rs` 单测扩展（正向执行→反向包→Controller 反向迁移→本地恢复/冲突/ownership→旧 epoch/凭据拒绝→daemon 重启） | 通过（容器） |
| 19-r1 P2：baseline 持久化失败回归（失败注入 → 旧 baseline 可加载/失败不可见/无临时残留） | `baseline_save_failure_before_rename_preserves_previous_and_cleans_temp`；M4/M5 变异红→回退绿（§5） | 通过 |
| 19-r1 P3.1：baseline 身份 scope 绑定与不匹配拒绝 | `BaselineScope` 封套（schema 2）+ `baseline_scope_missing` / `baseline_scope_mismatch`；`reverse_restore_rejects_baseline_scope_mismatch` + e2e 过期 baseline 拒绝（§2.2/§9） | 通过 |
| 19-r1 P3.2：目录 fsync 错误传播 | baseline / ownership `save` 均传播 open/sync 错误；`baseline_save_propagates_directory_sync_failure`、`handback_save_propagates_directory_sync_failure` | 通过 |
| 19-r1 P3.3：`commit.old_owner` 交叉校验 | `acquire_from_authoritative_views` 逐字段核对 source_owner；不一致测试覆盖 kind/runner_id/attempt_id/execution_epoch | 通过 |
| macOS `O_NONBLOCK` 间歇失败定位与修复（issue #18 关闭引用） | §10：400 EAGAIN 现场、accept 后 `set_nonblocking(false)`、探针红→绿、宿主全量 4 轮 0 失败 | 通过 |
| `cargo test --workspace` 全绿（只增不减） | 容器 **140 passed / 0 failed / 1 ignored**（既有 139 全通过 + 探针 1）；宿主 macOS **4 轮连续 140 passed / 0 failed / 1 ignored** | 通过 |
| `git status` 干净、不 push | 本地提交完成，提交后 `git status` 干净；未执行 push；无 `.qoder/` 等本地配置入库 | 通过 |

## 8. 未验证/诚实边界

- 未修改 EvoBuddy，未做 eb-kernel 对照路径变更（本任务未引入新的 eb-kernel 对应路径；沿用的 E2 执行权事务对照结论见 docs/15）。
- 未接入真实 ACP agent/OpenCode；e2e 使用既有 fake ACP agent 执行文件写入与终端命令，产出真实 `result.txt` 产物。
- 未实现本地 GUI 冲突对话框；按任务“最小实现”提供可复制中文提示与结构化 JSON。
- 未做进程级 `kill -9` 守护进程/整机重启与 Mars 服务器级重启；按 docs/14 缺口 6 三形态要求仍显式 BLOCKED（§6.3），不静默降级。
- 宿主 macOS 全量已连续 4 轮全绿（140/0/1）；macOS daemon 修复仅清除 accepted stream 的 `O_NONBLOCK`，未改 daemon 路由/协议/状态机语义，Linux 容器全量 140/0/1 无回退。
- `ReverseBundle` schema v1 未包含独立 `tenant_id`/`task_id` 字段（本轮未改反向包 schema）；`BaselineScope` 绑定包内全部身份字段（`migration_id` 为 Controller 租户作用域标识、`attempt_id`、`execution_epoch`、`session_id`、`session_package_path`、`remote_workspace`）与规范化 `local_workspace`。不同 task/migration 的 handback 至少改变 migration_id/attempt/workspace 之一，即被拒绝；若后续反向包增加独立 tenant/task 字段，必须同步纳入 `BaselineScope` 并提升 baseline schema。

## 9. 19-r1 复核修复记录（PR#19 codex 独立复审 RequestChanges）

- **P2 回归（必须修）**：在 `LocalBaseline::save_with` 增加 rename 前失败注入点（测试调用），`baseline_save_failure_before_rename_preserves_previous_and_cleans_temp` 断言注入失败后：`LocalBaseline::load` 仍返回旧 baseline 且逐项相等、失败候选新增文件不可见、目录仅含 `local-baseline.json` 无 `.tmp`。M4（吞掉注入错误继续 rename）与 M5（跳过失败清理）均使该测试红（退出码 101），恢复源码并 `cmp` 验证后转绿。
- **P3.1 scope 绑定**：`LOCAL_BASELINE_SCHEMA_VERSION` 升为 2，新增 `BaselineScope`（`deny_unknown_fields`）并随 `LocalBaseline` 持久化；旧 schema / 缺 scope / 空字段 / 非绝对本地路径均拒绝；恢复前将封套与已完整校验的 bundle 身份及 canonical 本机工作区比较，不匹配在写入前返回 `baseline_scope_mismatch`。新增单元回归覆盖 6 个包字段逐项篡改、不同本机 workspace、未绑定 scope 的非空 baseline 与持久化 JSON；e2e 增加持久化 baseline 跨 migration 复用拒绝断言。`ReverseBundle` 未增加字段（边界见 §8）。
- **P3.2 目录 fsync**：两个模块移除 `if let Ok(dir_file) ... let _ = ...`，改为 `sync_directory` 打开并 `sync_all` 失败返回 `io` 错误；`save_with` 注入点测试确认错误传播（baseline 与 ownership 各 1 项回归）。
- **P3.3 `commit.old_owner`**：`acquire_from_authoritative_views` 要求 `commit.old_owner` 的 `kind=remote_runner`、`runner_id`、`attempt_id`、`execution_epoch` 与 `source_owner` 逐字段相等，否则 `handback_epoch_mismatch`；现有不一致视图测试新增四字段逐项篡改断言。
- 验收测试：容器全量 **139 passed / 0 failed / 1 ignored**（§6.1）；未 push，无 `.qoder/` 等本地配置入库。

## 10. macOS daemon `O_NONBLOCK` 回归定位与修复（issue #18 关闭引用）

- **诊断（现场码/错误详情）**：Coordinator 报告新建三个测试在 macOS 全量 4 轮中 2 轮间歇失败。本机复现 `cargo test -p evoremote-controller --test e2_controller` 第 1 轮失败 `failure_semantic_commit_abort_race_single_winner_and_audited_loser`，响应码 `400`、错误 `bad_request`、消息 `"read body failed: Resource temporarily unavailable (os error 35)"`（`EAGAIN` 35）；不是新逻辑竞态。根因确认：`daemon.rs` 在 listener 上 `set_nonblocking(true)`，macOS/BSD accept 的 socket 继承 `O_NONBLOCK`，`handle_connection`/`read_request` 未清除非阻塞标志，客户端字节到达前的 `read` 立即 `EAGAIN` 并被映射为 400；Linux accept 不继承该标志，故容器不触发。
- **修复**：`daemon.rs` accept 分支对每个已接受 `stream` 调用 `stream.set_nonblocking(false)`；若失败则 `continue` 丢弃该连接，不把未阻塞化流交给 `handle_connection`。listener 保持非阻塞轮询（3ms WouldBlock 休眠）不变；`handle_connection` 既有 10s 读写超时保留；Linux 下显式设阻塞是幂等操作，行为不回退。
- **回归探针（红→绿）**：`crates/evoremote-controller/tests/e2_controller.rs::daemon_accepts_delayed_requests_without_inheriting_nonblocking` 建立真实 TCP 连接后等待 1s，要求服务端在客户端发送任何字节前不得先发响应（若 accepted stream 继承 `O_NONBLOCK`，服务端立即返回 400 EAGAIN，测试打印响应并失败）；随后发送延迟的 `GET /v1/capabilities` 并要求 200。修复前运行得到 `HTTP/1.1 400 Bad Request` + `read failed: Resource temporarily unavailable (os error 35)`（0 passed / 1 failed）；修复后同一测试通过（1 passed / 0 failed）。
- **验收**：本机 macOS `cargo test --workspace` 连续 4 轮退出码 0，均 **140 passed / 0 failed / 1 ignored**，上述三个受影响测试与探针每轮通过；Docker（Linux bookworm）`cargo test --workspace` **140 passed / 0 failed / 1 ignored**（既有 139 项全部保持通过 + 新增探针 1 项）。修复提交：本分支本地提交（不 push），随修复关闭引用 issue #18。
