# M-1 治理验收记录

2026-11-20，Windows 桌面版 26.1117.3838.0。工作目录起初只有 28 份基线文档。按授权建立私有 GitHub 仓库，把原始基线单独入库，治理变更另行提交。既有文档中 M0 仍为待评设计稿。

## 环境和调度

桌面内置 codex.exe 为 0.171.0-alpha.13，PowerShell 默认 npm codex 为 0.167.0。项目路径已有 trusted 记录。根 AGENTS.md、.codex/config.toml、.codex/agents 下的独立 TOML 和 .agents/skills 下的 Skill 均采用项目作用域。本次未修改全局设置。当前宿主会话为 danger-full-access、审批 never；CLI 另支持 read-only、workspace-write 和审批 on-request。角色继承父权限，角色的只读约定由指令约束。复核纯资料时可在启动父会话时选 read-only。项目配置仅指定并发数。

当前会话列出的 ID 为 gpt-6.2-astra、gpt-6.2-sol、gpt-6.1-terra、gpt-6.1-sol、gpt-6-astra、gpt-6-sol、gpt-6-luna、gpt-5.6-sol、gpt-5.6-terra、gpt-5.6-luna。均列出 low、medium、high、xhigh、max，两款 luna 以外还列出 ultra。旧 Work Desktop 缓存缺少两款 6.2。实际调用覆盖以下三种组合，其余仅有目录证据。

| 角色配置文件（均在 .codex/agents/） | 职责 | 模型 | 推理 |
|---|---|---|---|
| architect.toml | 设计契约及 ADR | gpt-6.2-astra | high |
| security_auditor.toml | 密钥、恢复、审批安全 | gpt-6.2-astra | high |
| researcher.toml | 独立检索及文档核实 | gpt-6.2-sol | low |
| implementer.toml | 获准范围内开发 | gpt-6.2-sol | medium |
| test_engineer.toml | 离线门禁与失败场景 | gpt-6.2-sol | medium |
| code_reviewer.toml | 最终高风险审查 | gpt-6.2-astra | high |

账号或客户端变更时，先查实际模型目录与档位，再做短只读调用。模型不可用时可依次核查同类旧版 Astra/Sol，或继承已验证的父模型；降低努力级别仅选其声明支持的值，并依根规则披露。高风险结论缺乏足够审查能力时交人工。完整上下文分叉继承父模型，显式选模型时用独立上下文并传入任务、角色文件和边界。

## 验收证据

| 项 | 操作及实测 |
|---|---|
| 1 根规则加载 | 在项目根执行桌面二进制的 `debug prompt-input`，模型输入包含根文件独有的文件写入交接规则。Git 初始化后，npm CLI 也呈现该规则。 |
| 2 角色与技能发现 | 在桌面提示输入中逐一匹配六份 TOML 的独有 description 及三份 SKILL.md 的 description，9/9。npm CLI 在 Git 初始化后也呈现抽查的安全角色和迁移 Skill 描述。会话启动时发现，既有聊天的工具清单不一定刷新。 |
| 3 模型与配置 | 两个二进制均通过 `app-server --strict-config --print-startup-config`。Python 3.12 tomllib 解析 7 份 TOML。桌面 `debug models --bundled`、本机目录和实际委派交叉验证；Astra/high、Sol/medium、Sol/low 各有成功返回。 |
| 4 并行委派 | 主 Agent 分派架构、安全、质量三项独立只读任务并收回结果。新会话提示给出含主 Agent 的四个席位，符合最多三个子 Agent。当前聊天的委派入口接受任务名、模型与推理档位，没有命名角色选择参数，因此显式提供项目角色文件。角色发现和真实委派分别验证。 |
| 5 架构审查 | 虚构场景的旧观测被拒绝；创建超时转入按身份对账；健康探针通过后仍等待切换批准。对应 ADR-005、007 和 T08、T09、T13、T18。 |
| 6 安全审查 | 拒绝将私钥写入 SQLite 或诊断包。DNS 回执丢失进入 Paused 并保留旧节点；切换批准不能复用于销毁，须按完整旧身份独立确认。对应 ADR-006、007 和 T09、T11、T17。 |
| 7 质量检查 | Skill 创建器 quick_validate.py 校验三个 Skill 均以 0 退出。验证时以 PYTHONPATH 引用本机已有 PyYAML，未安装新依赖。门禁检查当时的 32 份 Markdown，41 个相对链接均能解析。 |
| 8 无服务器验证 | 本地解析、发现、质量检查和基于合成 A/B 节点的桌面推演均完成。未创建 VPS、执行 Terraform、上传私钥、连接生产设施或触发构建。模型服务、官方文档与私有 GitHub 使用了网络。本阶段没有应用入口，产品测试、类型检查、扫描和真实 VPN 连通性仍待对应实施阶段。 |

治理交付共 12 份文件，包括根 AGENTS.md、.codex/config.toml、上表六份角色配置、本报告，以及 .agents/skills/architecture-review/SKILL.md、.agents/skills/quality-gate/SKILL.md、.agents/skills/migration-safety/SKILL.md。

人工确认后，建议从已有 PRD、八份 ADR 与 TEST_PLAN 逐项核对 M0 设计契约和证据缺口，优先评审 Windows runner、跨平台离线恢复和迁移签收条件。区分待定参数与冻结约束，再形成供人工签收的 M0 评审清单。

官方依据：[项目配置](https://learn.chatgpt.com/docs/config-file/config-basic) · [并发与角色文件](https://learn.chatgpt.com/docs/agent-configuration/subagents) · [根规则](https://learn.chatgpt.com/docs/agent-configuration/agents-md) · [项目技能](https://learn.chatgpt.com/docs/build-skills)。
