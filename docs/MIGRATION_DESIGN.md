# VPS 迁移与回滚

```mermaid
stateDiagram-v2
  [*] --> Preflight
  Preflight --> Staging: 前置检查通过
  Staging --> TargetHealthy: 部署与身份验证通过
  TargetHealthy --> SwitchApproved: 人工批准切换
  SwitchApproved --> Cutover: 更新 Endpoint
  Cutover --> ClientVerified: 客户端实连验证
  ClientVerified --> Retained: 人工签收并保存结果
  Retained --> DestroyApproved: 单独二次确认
  DestroyApproved --> Closed: 核实旧节点销毁
  Staging --> Paused: 失败或中断
  TargetHealthy --> Paused: 健康证据失效
  SwitchApproved --> Paused: 切换前置条件变化
  Cutover --> Paused: 失败或中断
  ClientVerified --> Paused: 签收前证据失效
  DestroyApproved --> Paused: 销毁结果未知
  Paused --> Staging: 观测后恢复部署
  Paused --> ClientVerified: 观测后重新验证客户端
  Paused --> Retained: 旧节点仍在且销毁审批失效
  Paused --> Closed: 已批准销毁且核实旧节点不存在
  Paused --> Rollback: 补偿获批
  Rollback --> RolledBack: 旧路径恢复并核实
  Closed --> [*]
  RolledBack --> [*]
```

| 阶段 | 完成证据 |
|---|---|
| 1 前置检查 | 权威设备、旧节点稳定 ID、State、备份可读性、目标能力/容量、SSH 信任、Endpoint 前像、必要客户端名单与回退窗口 |
| 2 创建目标 | 按供应商策略审批创建资源，验证实例 ID、账号和目标区域 |
| 3 初始化 OS | 固定 SSH 指纹，验证受支持镜像、时间、网络、防火墙与服务重启能力 |
| 4 部署 VPN | 固定 Backend 版本，启用自启 |
| 5 恢复配置 | 应用期望修订，独立保留原配置和回退引用 |
| 6 验证密钥关系 | 对照节点公开身份、客户端公钥与地址映射，检查吊销项 |
| 7 目标健康 | 验证服务、监听和隔离测试客户端，保存失败原因 |
| 8 批准切换 | 操作员确认目标、前像、策略与计划摘要 |
| 9 Endpoint 切换 | 审批后更新记录或分发对应修订，保存变更回执 |
| 10 客户端验证 | 按名单验证握手、流量、DNS 和预期出口，逐客户端记录修订与证据 |
| 11 持久化结果 | 操作员签收迁移，事务更新活动节点、配置修订、时间及证据 |
| 12 保留旧节点 | 保留连接、身份和回退能力，建议窗口 7 天，由评审确认 |
| 13 销毁旧节点 | 窗口结束后创建独立计划。提交销毁时再次键入完整资源身份并复核目标健康、活动引用与剩余客户端。Manual 回填外部销毁证据 |

迁移默认目标节点生成独立身份，客户端分发目标和回退两份受控版本。保留同一服务端身份属于显式例外，由风险策略审批及安全存储生命周期约束。切换前失败时旧节点继续服务，目标标记为待检查，清理另行批准。切换后失败时展示反向 Endpoint 差异，获批后恢复旧记录或重新启用旧客户端配置，再逐客户端验证。无法恢复的客户端持续跟踪。销毁阶段提交后旧机回滚选项消失，后续只能走灾难恢复。

进程中断后从 SQLite 阶段、外部回执、State、DNS 和 VPN 健康共同取证。DNS 已变而 DB 未提交时继续查目标与客户端证据，进入验证或人工补偿。未知结果统一进入 Paused。销毁回执丢失时按精确实例 ID 检查权威账号，状态无法确定时继续保留暂停。
