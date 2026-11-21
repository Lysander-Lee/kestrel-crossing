# 执行引擎

```mermaid
stateDiagram-v2
  [*] --> Planned
  Planned --> WaitingApproval: 存在审批门
  Planned --> Ready: 可执行
  WaitingApproval --> Ready: 审批有效
  Ready --> Running: 持有锁
  Running --> Verifying: 返回或结果未知
  Running --> Paused: 中断或取消待判定
  Verifying --> Ready: 安全重试或下一步
  Verifying --> Paused: 结果不明
  Verifying --> WaitingApproval: 下一审批门
  Verifying --> Succeeded: 后置验证通过
  Verifying --> Failed: 确认失败
  Paused --> Verifying: 重启后重新观测
  Failed --> RollingBack: 补偿获准
  RollingBack --> RolledBack: 补偿核实
  RollingBack --> Paused: 补偿不明
  Ready --> Cancelled: 无待判定副作用
  WaitingApproval --> Cancelled: 用户取消
  Cancelled --> [*]
  Succeeded --> [*]
  RolledBack --> [*]
```

每个 job 持久化不可变计划引用、当前步骤、attempt、进程实例、代际、取消标志和错误。每个操作先在同一事务提交 intent、幂等键、外部定位符和审计，再调用外部。返回后先记回执，再依独立观测确认结果。超时、崩溃与取消统一按“副作用可能已发生”处理。事务适用 SQLite，外部动作通过证据衔接。

应用级使用 OS 文件锁锁住工作区写命令，V1 串行执行云端变更。SQLite 短事务执行状态 CAS，scope 锁域记录项目、节点或 Terraform 根模块。Terraform 后端锁保护其文件。启动发现 Running、Verifying 或 RollingBack 的遗留记录，检查原进程及子进程是否终止，再记为 Paused。无法排除仍有操作运行时拒绝接管。取消关闭子进程及其进程树的能力列为跨平台验收项。

| 观察结论 | 恢复动作 |
|---|---|
| 预期后态已实现 | 写入验证回执，从下一步或待审批门推进 |
| 明确仍是前态且动作可安全重放 | 退避重试，沿用幂等键并复核审批 |
| 混合、未知或目标身份冲突 | 暂停等待进一步证据或经审批补偿 |
| 备份/远端前像可恢复 | 按独立补偿步骤记录意图、应用与验证 |

结果待定时保留持久化阻塞，覆盖涉及相同节点、资源身份或 Endpoint 的后续写计划。允许只读取证和满足独立审批与前置条件的补偿。旧计划过期时仍可记录已发生结果；未发生的危险步骤须重算基线并另行审批。已确认的外部副作用不会因计划过期而重放。

建议初始默认值为 API 请求 30 秒，SSH 连接 15 秒，外部步骤 15 分钟，可按类型配置。仅对可验证的瞬时错误重试，默认上限三次，使用带抖动的指数退避。认证失败、计划失效、未知资源状态直接阻断。取消只在副作用已定性且安全时结束，已完成的副作用保留审计。回滚执行相同门控、幂等和恢复规则，危险补偿须人工批准。
