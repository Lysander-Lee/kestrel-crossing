# 系统架构与 M0 评审

管理平面是本地 Python 模块化单体，由 CLI 前台驱动。SQLite 保存业务元数据和执行日志，安全存储保存凭据，Terraform State 保存云资源绑定。部署完成后，Linux 节点的本地服务、配置和密钥组成独立的数据平面。

```mermaid
flowchart LR
  subgraph work["管理设备"]
    cli["Python CLI"]
    db[("SQLite")]
    vault["系统安全存储"]
    tfState[("Terraform State")]
  end
  cloud["VPS API"]
  dns["可选 DNS 控制面"]
  vpn["Linux 节点和本地服务"]
  client["Windows 与 iOS 客户端"]
  archive[("离线加密归档")]
  cli --> db
  cli --> vault
  cli --> tfState
  cli -->|"Terraform 与只读发现"| cloud
  cli -->|"SSH 与 Ansible"| vpn
  cli -->|"可选记录变更"| dns
  cli -->|"备份或恢复"| archive
  client -->|"VPN 数据平面直连"| vpn
```

## 一致性边界

DB 事务提交计划和执行意图。外部操作随后执行，执行器依据状态观测核实结果，再提交业务状态。进程在两者之间退出时，恢复流程从意图与外部证据判断。远端配置、云资源、DNS 和 SQLite 之间采用明确的补偿和人工裁决。

## 评审结论与验收追踪

| 验收主题 | 设计与验证入口 |
|---|---|
| 模块职责和无环依赖 | [模块设计](MODULE_DESIGN.md) |
| Provider 和协议扩展 | [Provider 接口](PROVIDER_INTERFACE.md) · [VPN 接口](VPN_BACKEND_INTERFACE.md) |
| SQLite 模型与凭据隔离 | [数据模型](DATA_MODEL.md) · [密钥管理](KEY_MANAGEMENT_DESIGN.md) |
| 期望、观察、差异、审批 | [状态契约](DESIRED_STATE_DESIGN.md) · [调和](RECONCILIATION_DESIGN.md) · [威胁模型](SECURITY_DESIGN.md) |
| 异常退出和迁移回滚 | [执行器](EXECUTION_ENGINE_DESIGN.md) · [迁移](MIGRATION_DESIGN.md) |
| 节点独立运行 | [监控](MONITORING_DESIGN.md) · [验收 T01、T15](TEST_PLAN.md) |
| State 独立保管、恢复及单写 | [State 设计](TERRAFORM_STATE_DESIGN.md) · [备份与交接](BACKUP_RECOVERY_DESIGN.md) |
| 风险、证据缺口与实施顺序 | [风险登记](RISK_REGISTER.md) · [实施计划](IMPLEMENTATION_PLAN.md) |

M0 技术签收依据独立复核及本地证据。协议性能、跨平台工具链、云 API 行为和故障恢复需要后续验证。进入 M1 还需用户明确授权。[M0 签收记录](M0_REVIEW.md)
## 桌面化演进与双端共存边界（ADR-009）

按照 [ADR-009](adr/ADR-009-desktop-architecture.md)，系统在演进期维持清晰的新旧边界：

- `desktop/`：**跨平台桌面主工程**，其中 `desktop/src/` 为 React 19 + TypeScript 前端，`desktop/src-tauri/` 为 Tauri 2 Rust 控制面（IPC Command 与异步 Event 流推送，继续读写同构工作区 `nodes-attempts.sqlite3` 与节点状态）。
- `pvm/`：**既有 Python 基线实现**，在功能完全对齐前保持只读对照与本地 HTTP 开发后端角色（Vite 开发服务器可通过 `/api/v1` 代理直连联调）。
- **核心一致性边界不变**：无论经由 Python 还是 Rust 控制面触发，均严格遵守“期望修订与远端观察分离 -> 纯差异不可变计划 -> 摘要绑定审批 -> 单权威写入 -> 未知结果暂停与只读复采解锁”的 ADR-005 闭环。
