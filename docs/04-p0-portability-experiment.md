# P0 Agent 可携带性实验记录

- 日期：2026-12-18。
- EvoBuddy 基线：`29946a84fb529354111b9a313bf089f6646ae777`（包含 #55 kernel 与 #54 V2 合并）。
- 候选：OpenCode ACP，`opencode v2.5.1`。
- 结论：**P0 未通过，阻塞生产迁移与续接实现。** 当前证据只证明 ACP 握手和空 session 的本地加载；不证明非空执行上下文可导出、跨目录/主机迁移或在 Linux 恢复。

## 已执行的无模型调用检查

使用真实 OpenCode 可执行文件，通过 stdio ACP 发送 `initialize`、`session/new`、`session/load`；未发送 `session/prompt`，没有模型调用或 token 消耗。会话数据使用临时 HOME，未读取或复制用户登录状态。

| 检查 | 结果 | 含义 |
|---|---|---|
| `initialize` | 成功；能力包含 `loadSession: true`、session `list/resume/fork/close` | 仅为 provider 声明 |
| 同一临时目录创建并加载空 session | 成功 | 证明本地空 session 可加载，不是活动上下文恢复 |
| 将该 session 从 source 目录以另一个 cwd 调用 `session/load` | ACP `-32602`：session 不属于目标 cwd，并返回原目录 | 同一 session ID 不足以跨工作目录恢复 |
| `opencode session export` 空 session | 成功，643 字节 JSON | 导出含绝对 `location.directory` 与相对 `subpath`；须定义结构化路径迁移和隐私过滤 |
| `opencode session import --directory <target>` | 退出码 0，但单次 `--standalone` 进程结束后新 standalone 实例的 session list 为空 | 尚未证明导入持久性或可重新加载；不作为成功证据 |
| 目标 Linux 容器 | 未执行 | 本机 Docker CLI 可用，但 daemon 不可连接；跨主机/镜像验证缺失 |

实验创建的 session 位于隔离临时 HOME，不涉及用户已有 session。实验未检查非空 transcript、工具状态、凭据或外部效果。

## 阶段出口缺口

P0 仍需在不伪造 Agent 状态的条件下完成：

1. 对一个非空真实 session 证明导出、导入及上下文连续性；若必须执行模型请求，记录 provider、费用授权与结果，不能将握手替代为恢复证据。
2. 证明跨目录恢复时工作区路径和 provider 内部路径引用被安全结构化处理，不能对 transcript 做全局文本替换。
3. 确认 `$HOME`、登录态、数据库、插件、MCP、原生依赖和密钥是否为恢复隐式依赖，并证明秘密治理策略。
4. 在固定 Linux image digest 中执行目标导入和继续工作，验证架构、原生库、文件权限与依赖。
5. 验证停止源端写者、工具/子进程退出和未知外部效果处理。

在以上证据完成前，OpenCode profile 的 `resume_session` 必须保持 false；EvoRemote 不启用跨主机迁移。可继续实现与 Agent 无关的包校验、控制面和测试基础，但不将其标记为端到端交接完成。

## 第二轮记录

第二轮（2026-12-18，分支 `c2j/p0-experiment`）在不做模型调用的前提下执行了缺口 2、3、4、5，缺口 1 仍阻塞。结论与证据见 `docs/05-p0-experiment-round2.md`，脚本见 `experiments/p0/`，产物见 `experiments/p0/results/`。本文件首轮的结论不变：`resume_session` 保持 false。
