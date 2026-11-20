# ADR-003 VPN 协议首发与候选门槛

状态：WireGuard 首发约束冻结，其他协议待 PoC。

选择 WireGuard 作为第一实现，依据是 Windows / iOS 客户端、独立 peer 身份、Linux 集成和运维需求。IKEv2 / strongSwan 可利用原生客户端和证书，成本集中在 PKI 与策略。OpenVPN DCO 可降低特定平台数据面开销，需验证实际启用、客户端兼容和回退。SoftEther 多协议能力带来更大的配置与测试面。现有公开实验条件不同，暂不做性能排名。后续以同条件实测决定是否添加 Backend。

[技术证据](../TECH_STACK.md) · [VPN 接口](../VPN_BACKEND_INTERFACE.md) · [验证](../TEST_PLAN.md)
