# 模块设计

箭头表示源码依赖。组合根注入端口实现。用例之间用同一个门面内的顺序调用或持久化任务推进，接口和实体位于下层。

```mermaid
flowchart TD
  cli["CLI 与组合根"] --> app["应用用例"]
  cli --> adapters["基础设施适配器"]
  app --> domain["领域模型与策略"]
  app --> ports["端口契约"]
  adapters --> ports
  ports --> domain
```

| 模块 | 职责与边界 |
|---|---|
| CLI | 参数解析、只读计划展示、活动设备检查、显式审批、进程退出码。危险审批显示资源 ID 和后果 |
| Inventory | 管理供应商、服务器、逻辑 Profile、节点和客户端分配，维护活动节点引用 |
| Reconciliation | 采集委托给端口，领域差异计算无 I/O。输出可审批的有序计划 |
| Execution | 取锁、执行意图、限时调用、验证、补偿与恢复。通过依赖注入接收步骤处理器 |
| Migration | 生成分阶段任务图，管理审批、切换、签收与旧节点保留。执行由应用门面调用 Execution |
| Endpoint | 生成直接地址或 DNS 变更，维护配置修订，验证切换和回退 |
| Monitor | 采样、过期判定、证据汇总。观察失败不自动触发破坏性动作 |
| Backup | 归档、候选恢复、单写交接。通过仓储、State 与 SecretStore 端口访问数据 |
| 基础设施 | SQLAlchemy 仓储、Terraform/云 API、Ansible/SSH、WireGuard、DNS、系统密钥存储与文件锁 |

Python 目录建议为 `cli/`、`application/`、`domain/`、`ports/`、`adapters/`。依赖方向由 M1 静态依赖测试约束。CLI 建议提供 `status`、`plan`、`approve`、`execute`、`resume`、`migrate`、`backup` 和 `restore`，命令名在 M1 契约评审锁定。
## Tauri 2 桌面工程模块映射（ADR-009）

`desktop/` 工程按相同的无环依赖原则划分前后端模块，与 `pvm/` 保持契约同构：

- `desktop/src/`（前端展示与交互层）：`types/`（强类型契约与六态模型）、`api/`（Tauri `invoke` / 本地 HTTP 双传输适配器）、`styles/`（`tokens.css` 单一事实源）、`components/`（仅消费只读状态快照与动作回调的统一面板组件）。
- `desktop/src-tauri/src/`（Rust 控制面与系统适配层）：`journal.rs`（SQLite `attempts`/`approvals` 单写账本与 `reconcile_pending` 对账）、`lib.rs` / `main.rs`（Tauri 2 Command 注册与生命周期组合根），后续迭代接入 `russh`、系统密钥库与异步测速器。
