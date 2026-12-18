# AGENTS.md — EvoRemote

远端任务交接与执行控制（Rust：`crates/evoremote-protocol` 线类型与迁移状态机、`crates/evoremote-controller` 持久化 Controller、`experiments/p0` 可移植性实验）。

任何 agent 在本仓库工作时遵守以下规则。来自三轮外部审核与 P0 两轮实验的实战教训。

## 执行纪律（硬性）

1. **完成判定以磁盘为准**。输出 TASK-DONE 前：`git status` 与声明一致；声称"未 commit/push"时 `git log origin/<branch>..<branch>` 必须为空（实例：修复已自行提交推送却自报未推送）。
2. **报告/对账中的每句声明必须与 diff 严格一致**（实例：文档口径与实现矛盾——"CAS" 实为乐观版本控制；声明的对照范围与实际不符）。
3. **不把失败当 flake 重跑**；先定位根因（实例：CI/探针失败定位出锁竞态 P2）。
4. 每项修复配回归测试，且**测试语义不得弱化**——探针场景（并发、竞态、别名）要用更严格的形式锚定。
5. 提交前自查 `git status` 无本地工具配置（`.qoder/`、`.workmux*` 等）。

## 并发与锁（P0/P1 高发区）

6. **锁方案优先 flock**：`flock(LOCK_EX | LOCK_NB)` + 进程死亡内核自动释放——check-then-remove 接管存在复核与删除之间的竞态窗口（实例：16 线程 × 1200 轮命中 1 次双存活 owner，且该迭代已确认写入部分消失——probe13）。
7. **flock 持有者不得 unlink 锁文件**：unlink 一个被 flock 的文件会重引入双 owner。
8. **不变式：任何时刻至多一个实例持锁可写**。回归测试必须包含高并发压力场景（16 线程 × 1200 轮）且用变异验证（改回旧实现确认探针真的失败）。
9. **跨实例状态写入**：持久化优先于内存应用（persist-first），失败时回滚内存状态；state.tmp 用 0700 私有随机目录。

## 状态机与迁移

10. **一切转换走 `transition()`**：不得绕过状态表直接赋值（实例：迟到 Result 直接覆盖取消状态且绕过转换表——被审核探针实证）。
11. **危险回滚全部禁止**（docs/02 迁移状态机）：Committed→Blocked 类回边按 docs 语义处理；非法转换拒绝并落审计事件。
12. **幂等键跨重启稳定**、查重先于 gate、fingerprint 内生（非调用方提供）、加保留策略、禁并行迁移。
13. **拒绝也要落审计**：被拒的调用（迁移拒绝、审批拒绝）与成功同等记录。
14. **租户作用域**：migration_id/task_id 含租户作用域，存在性探测不得向跨租户调用者泄露。

## 线类型与反序列化

15. 线类型拒绝未知字段与坏版本号；对不受信输入的体积/深度设上限。
16. 声明与实现一致：能力/字段/校验的文档表述逐条与代码对应（实例：文档称 CAS、实现为乐观版本控制——如实改名或补实现）。

## 与 eb-kernel 的对照义务

17. 对照 EvoBuddy `crates/eb-kernel/src/kernel.rs` 的对应路径（create_run/create_task/dispatch/legacy-grant）时**逐行核对并如实标注已对照与未对照部分**——不允许只对照到 lookup 分支就宣布"匹配"（实例：部分路径未对照被审核要求补全）。
18. 实施方发现的 eb-kernel 侧问题（如 persist 前内存已改、幂等查找/插入分离锁）如实报告给 Coordinator，记入 EvoBuddy backlog。

## 审核与对账协议

- 审核：CodeBuddy 按 `/tmp/spec-codebuddy-review-<N>.md` 模式做对抗复审，verdict 格式 `[Reviewer → Coordinator] task_id=<N>-r<k> verdict=<...>`。
- 修复循环：verdict=RequestChanges → 修复 → 推送 → 请求复审。
- Coordinator 完成核验三件套：`git status` 与声明一致、分支增量与声明一致、全量测试复跑。
