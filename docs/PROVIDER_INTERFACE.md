# VPS Provider 接口

```mermaid
flowchart LR
  app["清单和执行用例"] --> port["VpsProvider 端口"]
  port --> manual["Manual"]
  port --> vultr["Vultr"]
  port --> ocean["DigitalOcean"]
  vultr --> tf["Terraform 生命周期"]
  ocean --> tf
  manual --> receipt["管理员提供验收证据"]
```

| 方法 | 输入 → 输出 |
|---|---|
| capabilities | ProviderContext → regions、managed_create/delete、import、reserved_ip、dns、版本与限制 |
| list_offerings | 区域、分页游标 → Region、Offer、image_id、可用状态、采集时间 |
| inspect | ServerRef → Observation&lt;Instance&gt;，包含账号绑定与稳定 ID |
| discover | 预登记项目与 job 标识、区域 → 候选列表和证据 |
| plan | ResourceIntent、基线 → ProviderPlan 或 ManualActionRequired |
| execute | 已校验计划、step_key、凭据引用 → ExternalReceipt 或 UnknownOutcome |
| import_binding | 确认后的 stable_id 与地址 → import receipt，随后验证无意外变更 |

请求含 project_id、provider_id、account_fingerprint、scope_id、operation_id、deadline。ServerRef 为供应商账户下不可变的 ID。错误分类为 Auth、Forbidden、RateLimited（含 Retry-After）、Unavailable、NotFound、Unsupported、Conflict、UnknownOutcome。明确 404 需同时验证账户权限与 ID 才能视为不存在。能力为 false 的动作先在计划阶段阻止。

| 实现 | 能力与限制 | 官方依据 |
|---|---|---|
| Manual | 登记操作员提供的实例标识、区域、地址和经旁路确认的 SSH 指纹。创建与销毁生成待办，由操作员在外部完成并回填证据。无可靠管理 API 的供应商采用此路径 | 本项目契约 |
| Vultr | v2 Instances 支持创建、读取、列表及按 ID 删除。Terraform 管理 `vultr_instance`，Reserved IP 是独立资源。东京候选为 nrt，美国从同一目录选择。地区存在、计算套餐可用和账号配额须分别验证 | [API](https://docs.vultr.com/api/) · [实例资源](https://registry.terraform.io/providers/vultr/vultr/latest/docs/resources/instance) · [发布](https://github.com/vultr/terraform-provider-vultr/releases) · [地区 ID](https://docs.vultr.com/vultr-server-status-json-endpoints) · [套餐可用性](https://docs.vultr.com/reference/vultr-cli/regions/availability) |
| DigitalOcean | Droplet 支持创建、读取、列表及按 ID 删除。Terraform 管理 `digitalocean_droplet`，Reserved IP 按数据中心约束评估。美国候选从实时目录选，日本覆盖依赖其他供应商 | [API](https://docs.digitalocean.com/reference/api/digitalocean/) · [Droplet 资源](https://registry.terraform.io/providers/digitalocean/digitalocean/latest/docs/resources/droplet) · [发布](https://github.com/digitalocean/terraform-provider-digitalocean/releases) · [区域](https://docs.digitalocean.com/platform/regional-availability/) |

云资源的生命周期写入统一由 Terraform 拥有。供应商 API 用于只读目录、发现及事后核实。创建前保存操作标识并把可发现标签加入计划。创建超时先核对 State 和账号内候选，唯一匹配时可审批后导入，多候选或无法排除已创建时暂停。删除绑定确切实例 ID，危险复合计划（包括替换和连带移除）逐项审批。Manual 外部删除也走同一审批门和回执流程。
