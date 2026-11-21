# 密钥生命周期

业务记录只存 SecretRef（logical_key_id、version、kind、可选公开 fingerprint、custody）。Token 或预共享密钥没有可公开的指纹时，仅保存逻辑引用、版本和适用的公开厂商 ID。禁止保存秘密正文或将其散列当作公开指纹。适配器提供 create、get、put_pending、commit、revoke_local、enumerate_refs。应用只在执行所需最小范围解析字节，审计记录引用与可用的公开指纹。Windows 选用户作用域 DPAPI，私有 ACL 目录保存密文 blob。macOS 使用 Keychain generic password item，以项目与版本定址，拒绝无交互解锁的场景暂停。可用平台绑定与恢复时的用户验证做适配器测试。

创建先生成、入安全存储 pending，再登记 DB pending 引用。提交安全存储版本并核验成功后，才将 DB 引用发布为 active 或供已审批轮换使用的 staged。崩溃后按 logical_key_id/version 对账，孤儿密文保留至裁决。读取检验类型、状态与适用的公开指纹，pending 和 revoked 不向执行器解析，锁定或缺失触发暂停。节点如需私钥则通过已校验 SSH 目标、受限临时位置与原子部署交付。Ansible 禁止日志和差异输出机密任务。客户端本地生成的私钥由客户端单独保管与恢复，管理端导出标明外部保管清单。

轮换新旧版本并存，审批后配置依赖方，验证新版本可用，再撤销远端旧权限并保留审计。正常退役的密钥仅在策略允许时保留到回退期限。已泄露密钥按紧急审批撤销，回退不得重新启用已泄露版本。WireGuard 撤销对应远端 peer，SSH 撤销 authorized_keys 或对应证书授权，Token 在供应商侧作废。删除本地副本与远端撤销分别核实。

独立密钥归档采用 age 的接收者加密，私钥或恢复材料离线保管且与归档分开。导入解密在受限工作区完成，核对版本与指纹，写入目标系统安全存储，再提交引用。DPAPI 密文、Keychain 导出文件和原设备登录态均不作为跨设备恢复依赖。外部保管客户端身份丢失时走新身份签发和旧身份撤销。历史归档可能含已撤销凭据，恢复按持久化撤销记录和远端状态验证。

[Microsoft DPAPI](https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) · [Apple Keychain Services](https://developer.apple.com/documentation/security/keychain_services) · [age 格式与仓库](https://github.com/FiloSottile/age)
