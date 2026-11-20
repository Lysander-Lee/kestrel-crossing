# Terraform State 管理

Terraform local backend 按 project_id / provider_id / scope_id 分开。建议每个受管服务器生命周期拥有独立根模块与 scope，避免迁移时的计划连带替换旧节点。活动文件为项目私有目录下的 `terraform/<provider_id>/<scope_id>/terraform.tfstate`，独立于 `db/` 与版本库。State、备份、保存计划、崩溃日志、本地变量与临时目录均处于严格 ACL 和已启用的 BitLocker/FileVault 加密卷。启用检查为写入前置。local backend 启用时 State 在解锁卷上可读，随归档再独立加密。备份和计划权限同 State，禁止 Git 跟踪 State、计划、秘密变量和缓存，纳入版本控制的只有配置模板及 Provider 依赖锁文件等非机密源资料。

Terraform 调用由本地工作区写锁再叠加 backend 文件锁保护，锁定使用有限等待。存在运行中子进程时保持阻塞。禁用绕过锁的执行方式，锁异常以进程和 State 证据处置，超时不足以安全接管。保存计划在应用前校验摘要、锁文件、Scope、State lineage/serial 和项目代际。涉及漂移时重新读云侧对象并重新计划和审批。

备份在持有写锁、无进行中云操作时读取一致的 State 和配置，记录版本、lineage、serial、哈希及 scope，生成独立加密归档。恢复到候选目录，核对每个 scope 对应的计划模板、锁文件及云对象。State 丢失优先恢复可信备份。若恢复内容陈旧，评估远端资源差异并人工裁决。无备份时从库存和供应商权威列表确认稳定资源 ID，在空 scope 中建立配置和逐项导入绑定，检查一对一、实际账号和区域，保存新 lineage。后续计划必须验证无意外创建、替换或销毁，存在任何变化进入独立审批。Manual 资产没有 Terraform State。

[local backend](https://developer.hashicorp.com/terraform/language/backend/local) · [锁](https://developer.hashicorp.com/terraform/language/state/locking) · [敏感信息](https://developer.hashicorp.com/terraform/language/state/sensitive-data) · [导入](https://developer.hashicorp.com/terraform/cli/import)
