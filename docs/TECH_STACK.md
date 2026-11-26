# 技术选型与证据

核查日期为 2026-11-20。版本是上游维护证据，M1 单独确定支持矩阵和锁定版本。许可证按实际组件区分，分发前复核对应版本。

| 组件 | 决策与维护依据 |
|---|---|
| Python | 采用仍受支持的 CPython 3.12 或 3.13，首个基线由 Win/macOS 兼容和依赖锁定决定。PSF License，支持周期和发布见上游。[版本状态](https://devguide.python.org/versions/) · [仓库与许可](https://github.com/python/cpython) |
| SQLite | 数据本地存储，WAL、事务、完整备份；使用随受支持 Python 提供并验证过的 SQLite。公共领域，版本维护见变更记录。[文档](https://www.sqlite.org/docs.html) · [版本记录](https://www.sqlite.org/changes.html) · [源码与许可](https://sqlite.org/src/doc/trunk/README.md) |
| SQLAlchemy / Alembic | 2.x ORM 与单版本链迁移，SQLite batch 支持。均为 MIT，使用上游版本历史与变更日志核查。[SQLAlchemy 文档](https://docs.sqlalchemy.org/en/20/) · [仓库](https://github.com/sqlalchemy/sqlalchemy) · [Alembic 文档](https://alembic.sqlalchemy.org/) · [仓库](https://github.com/sqlalchemy/alembic) |
| Terraform | 供应商资源生命周期和独立本地 State，当前 Terraform 源码使用 BUSL-1.1；个人使用为本项目假设。作为外部可执行依赖，重新分发需评审。[文档](https://developer.hashicorp.com/terraform/docs) · [仓库与许可](https://github.com/hashicorp/terraform) · [发布](https://github.com/hashicorp/terraform/releases) |
| Terraform Provider | Vultr v2.33.2（2026-10）、DigitalOcean v2.108.0（2026-11）的正式发布证明仍有维护。均为 MPL-2.0，能力按 [Provider 接口](PROVIDER_INTERFACE.md) 核查。[Vultr 版本](https://github.com/vultr/terraform-provider-vultr/releases/tag/v2.33.2) · [Vultr 许可](https://github.com/vultr/terraform-provider-vultr/blob/master/LICENSE) · [DO 版本](https://github.com/digitalocean/terraform-provider-digitalocean/releases/tag/v2.108.0) · [DO 许可](https://github.com/digitalocean/terraform-provider-digitalocean/blob/main/LICENSE) |
| Ansible Core | 使用 Playbook 与 SSH 适配器配置节点。GPL-3.0-or-later，维护窗口随版本线。[控制端要求](https://docs.ansible.com/projects/ansible/latest/installation_guide/intro_installation.html) · [版本维护](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html) · [仓库与许可](https://github.com/ansible/ansible) |
| pytest | MIT，纯领域和临时库/假适配器测试。[文档](https://docs.pytest.org/en/stable/) · [仓库与许可](https://github.com/pytest-dev/pytest) · [变更记录](https://docs.pytest.org/en/stable/changelog.html) |
| age / Minisign | 归档加密与清单来源认证，分别采用 BSD-3-Clause 和 ISC。age 观察到 v1.3.2（2026-08）。Minisign 根据上游发布和平台验证决定锁定版本。[age 规范与许可](https://github.com/FiloSottile/age) · [age 发布](https://github.com/FiloSottile/age/releases/tag/v1.3.2) · [Minisign 文档](https://jedisct1.github.io/minisign/) · [仓库、许可与发布](https://github.com/jedisct1/minisign) |
| Linux 节点 / 系统安全存储 | Ubuntu LTS 候选，使用发行版签名软件包和 systemd 自启。Linux 内核 GPL-2.0-only，发行版组件按包授权。DPAPI 和 Keychain 是随 OS 维护的系统 API。[Ubuntu 生命周期](https://ubuntu.com/about/release-cycle) · [Linux 仓库与许可](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/COPYING) · [systemd 仓库和文档](https://github.com/systemd/systemd) · [DPAPI](https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) · [Keychain](https://developer.apple.com/documentation/security/keychain_services) |

Windows 作为管理端与 Ansible 的控制端约束有冲突。上游不支持 Windows 原生控制端，也建议 WSL 仅作开发用途。建议 Windows CLI 保留 DPAPI 与工作区，在 M1 用 WSL2 做开发原型，以临时 Linux VM 作为 V1.0 正式 runner 的候选。VM 增加镜像维护和启动时间，需要验证启动超时、取消、进程回收与跨边界密钥交付。macOS 采用本地控制端。[安装文档](https://docs.ansible.com/projects/ansible/latest/installation_guide/intro_installation.html) · [Windows 支持边界](https://docs.ansible.com/projects/ansible/latest/os_guide/intro_windows.html) · [ADR-001](adr/ADR-001-architecture.md)

## VPN 候选评估

| 指标 | WireGuard | IKEv2 / strongSwan | OpenVPN DCO | SoftEther |
|---|---|---|---|---|
| 安全性 | 固定现代套件、每 peer 公钥，便于最小权限，密钥交换和撤销由管理面负责 | IKEv2/IPsec 加证书信任链，可做系统级身份和撤销，须约束套件、证书及 EAP | TLS 控制层、AEAD 数据通道，须管理证书与密码套件，确认 DCO 兼容 | 原生 TLS 和多兼容协议增加配置面，选定并限制协议、加密与身份路径后再评估 |
| Windows 与 iOS | 两端有官方客户端，逐应用版本验证导入与重连 | 两端内建 IKEv2，上游文档给出证书和标识互操作 | 两端可用 OpenVPN Connect。Windows 支持 DCO，iOS 验收按用户态客户端 | Windows 原生 SoftEther 客户端。iOS 需经当前稳定版启用的兼容协议，如 OpenVPN 兼容路径，须用实机确认 |
| 移动切换及恢复 | 验证后接受 peer 源地址变化，可恢复握手。目标服务器地址切换须另验 | MOBIKE 可在双方支持时维持 SA 地址迁移，休眠与失败后的重建需测 | DCO 是数据面卸载，客户端重连策略决定切换恢复 | 恢复取决于实际选用协议、客户端与服务版本，需分路径测 |
| 部署与运维 | Linux 内核和现有工具，配置面较小。需管理 peer 地址、发布和撤销 | 证书签发、续期、信任链和两端策略增加成本 | 管理 PKI、配置版本及内核/驱动能力，记录实际 DCO 激活与回退 | 服务端多协议组件、虚拟 Hub 和不同客户端配置增加支持矩阵 |
| 许可证与开放维护 | Linux 内核代码 GPL-2.0，Windows 和 Apple 客户端代码为 MIT。项目按组件分仓维护 | strongSwan GPLv2；6.1.0（2026-09）是维护证据 | 社区 OpenVPN GPLv2，附上游例外和条款。v2.7.9（2026-11）为维护证据，驱动及 Connect 各自核查 | 稳定树 Apache-2.0，稳定 v4.41-9787-rtm（2025-05）；开发树功能不能直接视为稳定版支持 |

[WireGuard 协议](https://www.wireguard.com/protocol/) · [安装与客户端](https://www.wireguard.com/install/) · [源码仓库与维护](https://www.wireguard.com/repositories/) · [Windows 许可](https://git.zx2c4.com/wireguard-windows/tree/COPYING) · [Apple 许可](https://git.zx2c4.com/wireguard-apple/tree/COPYING)

[strongSwan 仓库与许可](https://github.com/strongswan/strongswan) · [发布](https://github.com/strongswan/strongswan/releases/tag/6.1.0) · [Windows](https://docs.strongswan.org/docs/latest/interop/windowsClients.html) · [iOS](https://docs.strongswan.org/docs/latest/interop/ios.html) · [MOBIKE](https://docs.strongswan.org/docs/latest/features/mobike.html)

[OpenVPN 仓库与许可](https://github.com/OpenVPN/openvpn) · [发布](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.9) · [DCO 构建兼容](https://github.com/OpenVPN/openvpn/blob/master/README.dco.md) · [Windows Connect DCO](https://openvpn.net/connect-docs/openvpn-dco/) · [iOS Connect](https://openvpn.net/connect-docs/ios-installation-guide/)

[SoftEther 文档](https://www.softether.org/4-docs) · [稳定版仓库和许可](https://github.com/SoftEtherVPN/SoftEtherVPN_Stable) · [稳定版发布](https://github.com/SoftEtherVPN/SoftEtherVPN_Stable/releases/tag/v4.41-9787-rtm) · [开发仓库](https://github.com/SoftEtherVPN/SoftEtherVPN)

## 公开实测与限制

| 实测来源 | 观测结果 | 对本项目的限制 |
|---|---|---|
| Wireless 远程接入对比 | Raspberry Pi 客户端 TCP 中位吞吐约为 WireGuard 89.88、strongSwan IPsec 89.21、OpenVPN UDP 66.93 Mbps。论文亦采集 RTT 与 CPU | 测试客户端和网络与个人 VPS 不同，无法把 OpenVPN UDP 数据外推到 DCO。[原始论文](https://www.mdpi.com/2410-387X/10/5/61) |
| TUM 网关实验 | 对 WireGuard、IPsec、OpenVPN 实测吞吐、延迟与扩展性，提供高吞吐场景参照 | 站点到站点及旧工具版本，难以推断 Windows / iOS 行为。[原始论文](https://www.net.in.tum.de/fileadmin/bibtex/publications/papers/2020-ifip-moonwire.pdf) |
| Netgate DCO 实验 | Netgate 4100 上 AES-256-GCM 的 iperf3 测量为用户态 207.3 Mbps、软件 DCO 213.1 Mbps、AES-NI DCO 751.2 Mbps、QAT DCO 1,064.8 Mbps | 用户态与软件 DCO 的加速条件也不同，不能将差异全部归因于 DCO。FreeBSD 与候选 Linux 节点及 Windows 驱动有差异。[测量白皮书](https://www.netgate.com/hubfs/Netgate%20White%20Paper%20-%20OpenVPN%20Data%20Channel%20Offload.pdf) |
| 筑波大学项目方 SoftEther 试验 | 原生 SoftEther 协议在 2012 年实验中达到约 980 Mbps | 旧版、单实验环境，自有协议测量不能代表计划用于 iOS 的兼容路径。[原始实验](https://www.softether.org/features/1._Ultimate_Powerful_VPN_Connectivity) |

暂无覆盖四者且同时控制硬件、DCO、客户端、CPU/内存和恢复条件的数据。项目当前不对资源开销、吞吐、延迟或断线恢复排序。因首发需求集中在独立身份、Windows/iOS 连接和低运维负担，推荐 WireGuard。strongSwan 保留为原生客户端与证书场景候选，OpenVPN DCO 保留为互操作候选，SoftEther 在明确多协议价值并核实稳定版兼容路径后再推进。候选入选由 [测试计划](TEST_PLAN.md) 的同条件实验和 [ADR-003](adr/ADR-003-vpn-backend.md) 评审决定。
## 桌面应用与控制面演进（ADR-009）

依据项目负责人授权的 [ADR-009](adr/ADR-009-desktop-architecture.md)，桌面端产品形态向跨平台原生桌面应用演进，保留现有 `pvm/` Python 基线用于对等验证：

| 层级 | 选型与说明 |
|---|---|
| 桌面壳与控制面 | **Tauri 2 + Rust（Tokio）**：原生系统托盘、自动更新与跨平台安装包（Windows/macOS/Linux），内置 `rusqlite`（SQLite 单写账本）、原生 DPAPI / Keychain / Secret Service、`age` 与 `zeroize`，以及纯 Rust `russh` 异步运维适配器 |
| 前端界面工程 | **React 19 + TypeScript + Vite + Tailwind CSS v4**：基于 `tokens.css` 单一 CSS 变量源实现 Apple Liquid Glass 视觉体系，配合 `lucide-react` 线框图标与无样式可访问原语；不引入与 Token 冲突的重型组件库 |
| 远端收敛 Agent | 保持零外部运行时依赖，继承已验证的 `sing-box` / WireGuard + `nftables`（计数器归零）原子部署与回滚机制 |
