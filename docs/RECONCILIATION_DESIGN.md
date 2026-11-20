# 调和与人工审批

```mermaid
flowchart TD
  load["加载期望与活动写入代际"] --> observe["按能力采集实际状态"]
  observe --> ready{"相关证据完整且新鲜"}
  ready -->|"否"| blocked["记录阻塞原因"]
  ready -->|"是"| compare["生成差异与风险分级"]
  compare --> drift{"存在差异"}
  drift -->|"否"| noop["记录一致"]
  drift -->|"是"| plan["持久化不可变计划"]
  plan --> approved{"达到风险级别所需审批"}
  approved -->|"等待"| waiting["保留计划供人工审核"]
  approved -->|"满足"| verify["校验前置条件并交给执行器"]
```

Diff Engine 以 `path、desired、observed、confidence、action、risk、reason` 输出字段差异。Provider 与 Backend 报告不可变属性和功能限制。未知或无法归属的漂移只报告。删除、替换、冲突路由和断连变更通过统一风险策略升级。

Execution Plan v1 包含 plan_id、plan_digest、writer_epoch、关联资源与锁域、desired_revision、基线观察指纹及新鲜度规则、生成时间与到期时间、风险等级、按依赖拓扑排序的 steps。每步有 step_key、目标资源、幂等键、前置条件、预期可观测结果、超时、重试类别、补偿策略。云计划另绑定 Terraform 配置、Provider 锁文件、保存计划摘要和 State lineage/serial。

迁移签收、旧机销毁及人工退役等指令由明确的工作流意图产生。即使配置差异为空，也建立同样的调和记录和计划，包含动作原因、当前期望版本及最小证据集合。适配器不直接从工作流命令取得副作用权限。

审批保存 approver、writer_device、epoch、plan_digest、gate、scope、approved_at 和 expires_at。执行时比较作用域、当前代际、期望修订、依赖字段的证据及过期时间。可重复采样而语义一致的证据可通过。变化使旧审批失效并生成新计划。每个审批只可原子绑定一个 job，恢复该 job 时仍验证时限及尚未实施的高风险前置条件。已完成的步骤按预期后态判断。

默认从只读调和开始。显式执行后，安全步骤可自动推进，涵盖本地采样、生成报告、观察结果写入以及策略已授权且可验证的隔离节点准备。高风险步骤等候人工。后置验证至少按实际状态重新采集当前步骤涉及字段，迁移还要求真实客户端验证。无法判断时暂停并保存证据。
