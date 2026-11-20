# 期望状态与实际状态

版本由三部分构成。schema_version 定义结构，revision 标识单对象期望版本，writer_epoch 标识当前权威写入代际。实际观察按 active epoch 内的每次采集序号保存。审批绑定具体期望、用于比对的观察证据、资源身份和执行步骤。

```mermaid
flowchart LR
  user["用户修改"] --> desired["期望快照"]
  resources["云、节点与 DNS"] --> actual["实际快照"]
  desired --> diff["确定性差异"]
  actual --> diff
  diff --> plan["计划与审批"]
  plan --> runner["执行器"]
  runner --> resources
  runner --> verify["执行后重新观测"]
  verify --> actual
```

| Schema | 必填字段 |
|---|---|
| Desired v1 | schema_version、writer_epoch、node_id、revision、intent、server_id、profile_id、protocol、service_enabled、listen_port、peer 列表、endpoint_policy、config_revision、规范化摘要 |
| Desired peer | assignment_id、分配地址或网段、客户端公钥或身份指纹、凭据版本引用、enabled |
| Actual v1 | schema_version、writer_epoch、node_id、sample_seq、observed_at、expires_at、provider-resource/SSH/VPN/DNS 各自的 observed_at、status、reason_code、sanitized_values、资源指纹 |
| Actual 观测值 | 云实例 ID 与状态、主机密钥指纹、服务状态、节点公开身份、peer 公钥和网段、DNS 记录或直接 Endpoint、后端配置摘要 |

intent 为 `present`、`retired` 或 `absent`。首次部署先登记候选节点，再写入 Desired。观测状态为 `known`、`absent`、`unknown`、`unsupported`。只有适配器提供的明确不存在证据进入 absent。部分采集允许保存，但依赖未知、过期或不支持证据的变更阻塞。运行观测不改变期望。期望通过 compare-and-swap 写入，保留历史，恢复时验证摘要和平台无关字段。

序列化采用固定字段、UTF-8、确定性 JSON、地址规范化、无序 peer 按 ID 排序，保留语义有序数组。摘要基于规范化内容计算 SHA-256，计划另有版本化摘要。私钥、Token、凭据正文和完整客户端配置排除在两种 Schema 之外。结构迁移先升级候选库并保留原始归档，对未知 schema fail closed。

## 类型和有效性规则

- 通用整数包括 epoch、revision 和 sample_seq，均为非负且在其作用域内单调递增。标识符使用 UUID 字符串。端口范围为 1–65535，时间采用 UTC。摘要字段自身不参与其摘要计算。
- Desired 的 service_enabled、peer enabled 为布尔值。peer 列表中 assignment_id 唯一，地址或网段不得在同节点重叠。endpoint_policy 是含 `kind`、`host`、`port` 的对象，kind 为 `direct`、`reserved_ip` 或 `dns`。协议特定字段由 Backend 声明并验证。
- Actual 的 provider、ssh、vpn、dns 为分别带状态的观测对象。known 必须携带归一化值，absent 必须有明确证据，unknown 与 unsupported 只记录原因。依赖项有各自采样时间，整体 expires_at 不覆盖更早过期的依赖项。
- 新代际保留期望意图，但重新发布当前期望快照并启动新的观察序列。跨代际实际观察可查阅，审批与执行只使用当前代际的记录。
