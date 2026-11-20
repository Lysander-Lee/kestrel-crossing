# VPN Backend 接口

```mermaid
flowchart LR
  useCase["部署与观测用例"] --> vpnPort["VpnBackend 端口"]
  vpnPort --> wg["WireGuard 首发"]
  vpnPort -.-> ike["IKEv2 候选"]
  vpnPort -.-> ovpn["OpenVPN DCO 候选"]
  vpnPort -.-> soft["SoftEther 候选"]
  wg --> transport["SSH 与 Ansible 端口"]
```

| 方法 | 契约 |
|---|---|
| capabilities | 报告系统、客户端、身份种类、认证模式、更新语义、健康探测及原地变更能力 |
| validate | NodeSpec、ProfileSpec、PeerSet → 参数和拓扑诊断，纯函数 |
| observe | NodeRef、deadline → BackendObservation，包含版本、服务、公开身份、peer 状态和证据时间 |
| plan_config | 期望与观察 → 操作和影响清单，标明服务重启、替换或断连风险 |
| apply_config | 经门控的操作与 SecretRef → ConfigReceipt，返回非敏感修订和配置摘要 |
| verify | 目标与探测级别 → 健康证据、错误码和配置核对结果 |
| render_client | 客户端分配、端点和配置版本 → 机密输出句柄，调用者负责受控交付 |
| plan_revoke | assignment_id 与身份版本 → 撤销计划和影响范围 |

通用身份为类型标记、公开标识及秘密引用。WireGuard 使用 peer 公钥与允许网段，IKEv2 可使用证书引用，其他 Backend 在 PoC 中落实兼容声明。能力缺失产生 Unsupported，并阻止依赖步骤。传输失败、配置不合法、身份冲突与结果未知需要分流，结果未知回读配置修订后再处理。

WireGuard 以 Linux 节点为目标。节点私钥通过受控密钥通道交付，节点上由服务用户读取，启动启用并验证持久化。配置更新采用受限暂存、校验、原子替换和状态核验。客户端私钥优先由客户端生成，导入时登记公钥。管理端生成和交付仅在明确需要时启用。轮换或撤销逐客户端审批，后置验证包含被撤销身份不可连接及未受影响客户端仍可连接。
