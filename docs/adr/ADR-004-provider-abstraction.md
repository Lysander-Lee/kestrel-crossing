# ADR-004 Provider 能力端口与 State 边界

状态：设计提案待评审。

不同供应商的区域、配额、IP 转移和 API 不一致。采用版本化能力契约，Terraform 作为云资源生命周期唯一写入路径，云 API 用于读，Manual 用于已购资产或没有可靠 API 的供应商。直接用 SDK 写入虽可减轻 HCL 适配，却会重复生命周期逻辑并影响 State。远端 State backend 可支持协同但增加账号和可用性依赖。V1 使用分 Scope local backend、加密卷与独立加密归档，代价是必须演练备份和导入。

[Provider 契约](../PROVIDER_INTERFACE.md) · [State 设计](../TERRAFORM_STATE_DESIGN.md)
