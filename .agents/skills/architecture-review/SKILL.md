---
name: architecture-review
description: 评审本项目架构提案、模块契约和对冻结 ADR 的影响。
---

# architecture-review

从 docs/ARCHITECTURE.md 和受影响 ADR 找到对应契约。沿一项操作追踪期望修订、观测有效期、差异、计划摘要、审批、执行和执行后取证。用结果未知及观察过期两个反例检查重复操作。

核对密钥引用和独立恢复材料，迁移边界按 migration-safety 检查。把每个偏差关联到原文、触发条件、影响和修改建议。区分冻结决策、待评候选与已批准实现，向主 Agent 返回通过、需修订或需人工决策。
