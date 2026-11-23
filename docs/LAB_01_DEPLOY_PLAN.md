# LAB-01 首轮单客户端部署计划

状态为**首轮纯隧道与第二轮受控 IPv4 出口实机验收通过**（2026-11-23）。实机变更均经只读观测、不可变计划摘要、人工批准与后态核验闭环执行。

## 范围与执行顺序

| 步骤 | 操作与通过条件 |
|---|---|
| 只读复采 | 用 GCP 项目、区域、实例名和稳定实例 ID 确认 LAB-01。核对公网 IPv4、网卡、有效 VPC 防火墙、可信 SSH 主机公钥和登录方式。在来宾机复核 Ubuntu 24.04、内核模块、现有路由、IPv4 转发、包、端口、服务和防火墙所有权。 |
| 形成来宾机计划 | 一个 WireGuard peer、一个公网来源 IPv4 `/32`、一个专用隧道子网。指定节点与客户端的公开身份及已激活的节点密钥引用。复核地址池与 VPC 和测试客户端路由无重叠。计划绑定目标、动作、配置修订、观察、实现摘要及检查有效期。 |
| 审批来宾机部署 | 依计划按需安装 `wireguard-tools`，创建专用 nftables 表、systemd 服务和 `wg-quick@wg0` 配置。只允许该 `/32` 的外层 `51820/UDP` 和隧道内指定 peer 到节点地址的 ICMP 探测。核对新 SSH 会话、服务自启、端口、公开身份和规则。GCE 与 Linux IPv4 转发保持关闭。 |
| 独立审批 VPC 入站 | 来宾机核验通过后，按专门审批为 LAB-01 专用 VPC 标签配置一条仅允许该 `/32` 到 `51820/UDP` 的规则。先核对标签和规则所有权，变更后查询 `nic0` 的有效规则和作用范围，保留现有 SSH 规则。若验证失败，按获批补偿撤销本次专用规则。 |
| 客户端验证与签收 | 测试客户端使用节点公钥和本次公网 Endpoint，仅路由节点隧道地址。核对握手及 ICMP 往返，测试管理端离线后重新连接。重启验证单独批准。记录公开身份、时间、配置修订、节点状态和脱敏结果。 |
| 回退或卸载 | 仅撤销本次拥有的云规则和来宾机资源。先收回 UDP 入站，随后在另外批准的卸载计划中停用实验接口和服务、清除专用表和配置，验证 SSH。软件包保留。未知结果保留两侧取证，等待人工核对。 |

公网出口、NAT、DNS 和生产流量留待后续计划。

## 运行入口与本地数据

操作员在 Git 仓库之外使用私有工作区。来宾机目标 SSH 账户须已有独立登录凭据并支持非交互提权。Windows 控制端通过受控的 WSL Ubuntu Ansible runner 使用已有凭据。密钥文件路径指向 WSL 本地普通文件，权限仅当前用户可读。先通过可信渠道核对 Ed25519 主机公钥，单独登记 SSH 访问权限如有需要须明确批准。

在私有工作区填写 `lab01-spec.json`。字段 `instance_id`、`endpoint`、`ssh_user`、`host_key` 填本次实测身份和已核验的完整 OpenSSH 主机公钥。字段 `source_cidr`、`server_address`、`peer_address` 分别填写客户端公网 `/32`、隧道地址和 peer `/32`。字段 `server_public_key`、`peer_public_key` 填两端 WireGuard 公钥，`revision` 填本次配置修订。字段 `secret_ref` 使用 Windows DPAPI 的节点 WireGuard 密钥引用，包含 `logical_key_id`、`version`、`kind=wireguard-private-key`、`fingerprint` 和 `custody=local`。客户端私钥留在客户端。

以下为控制端顺序，命令中的路径和摘要由操作员从私有工作区填写。

```text
python -m pvm.lab01 --workspace <path> --ansible <wsl-ansible-executable> observe --identity-file <wsl-ssh-identity>
python -m pvm.lab01 --workspace <path> --ansible <wsl-ansible-executable> plan install
python -m pvm.lab01 --workspace <path> --ansible <wsl-ansible-executable> approve <plan-sha256>
python -m pvm.lab01 --workspace <path> --ansible <wsl-ansible-executable> apply <plan-sha256> --identity-file <wsl-ssh-identity>
python -m pvm.lab01 --workspace <path> status
```

确认批准后才调用 `apply`。观察限时 15 分钟，批准限时 5 分钟且跟随观察到期。同一目标的批准和执行意图固定保存在 Windows 用户私有目录，换工作区后仍检查原记录。结果未知时 `status` 显示待定，`observe` 可复采；现场需人工对照来宾机记录、服务、包和规则，入口暂停后续写入。

`deploy.yml` 是受信控制端的内部任务，直接运行无法获得项目审批。具备 LAB-01 提权权限的操作员同时拥有系统管理员权限，其独立操作依照项目人工门禁。管理端通过匿名管道和 WSL 内存文件描述符交付节点密钥，节点配置由 root 保管。真实密钥、云凭据、Terraform State 和实测计划不得放入 Git。

## 离线验收记录

- Windows 逐文件计算 SHA-256，核对 WSL 中的测试副本。用独立网络、只读源码和临时目录运行 Ansible 语法检查及 LAB-01 专项 pytest，26 项通过。覆盖审批过期、观测漂移、匿名描述符密钥交付、Ansible 回执、回退残留和未知结果阻断。
- 上一轮静态复核的五项问题已重新核对。结论适用于可信操作员和本地 runner。VPC 变更、真实 SSH 与 DPAPI 联动、软件包和 systemd 的实机行为、客户端握手与往返流量等待后续批准和取证。
## 实机验收记录（2026-11-23）

### 首轮纯隧道与重启自恢复（T01 / T15）
- **实机部署与修复**：首次 `apply`（`d0ab8cee...`）安装 `wireguard-tools 1.0.20210914-1ubuntu4` 后，因 Ubuntu 24.04 下 `ip -j link show type wireguard` 返回空对象 `[{},{}]` 触发 `KeyError`，安全暂停机制正常生效（记录 `pending` 且未写入脏配置）。修复 `lab01_live.py` 为 `link.get("ifname")` 并人工对账标记 `reconciled` 后，依次跑通 `install`（`757cf3d7...`）、`uninstall`（`ae31045b...`）、直连修订 `lab01-win-tunnel-v2` 重装（`7f157cf4...`）与同修订幂等复跑（`2e2e32e2...`，`ActiveEnterTimestamp` 不变，0 服务重启）。
- **VPC 与实连**：为 `vpn-lab-01` 绑定标签 `pvm-lab01-wg` 并创建 `pvm-lab01-wg-windows`（仅放行测试端公网 `/32` → `udp:51820`），保留 `default-allow-ssh`。Windows 客户端实连握手成功，`ping 10.203.218.1` 4/4 全通（平均 279ms，0 丢包），隧道内 TCP 22 被 `nftables` 静默丢弃。
- **T15 重启自恢复**：来宾机软重启（`uptime -s` 更新为 `2026-11-23 09:55:04 UTC`）后，`wg-quick@wg0`、`pvm-lab01-firewall.service` 与 `table inet pvm_lab01` 自动拉起，Windows 客户端无需手动操作在 3 秒内自动重连，`ping 10.203.218.1` 4/4 全通（平均 278ms）。

### 第二轮受控 IPv4 公网出口与 Clash Meta 接入
- **部署与隔离**：支持可选 `ipv4_egress=true`（保持 GCE `canIpForward=false`）。经 `uninstall`（`cdcff0eb...`）与 `install`（`151480a2...`）切至修订 `lab01-win-egress-v1`，写入 `/etc/sysctl.d/99-pvm-lab01.conf` 开启 `net.ipv4.ip_forward=1`，并在 `inet pvm_lab01` 增设 `forward`（仅放行公网 IPv4、丢弃私有/VPC/Cloud Metadata `169.254.0.0/16` 与 IPv6）及 `postrouting`（`ens4` masquerade）。同修订幂等复跑（`d92cb660...`）0 重启。
- **零影响定点验收**：Windows 端通过 `/32` 定点路由直连 `https://1.1.1.1/cdn-cgi/trace` 返回 `ip=198.51.100.14`（`colo=SEA` / `loc=US`），UDP DNS（`1.1.1.1:53`）与 ICMP 3/3 全通；Cloud Metadata（`169.254.169.254:80`）与 VPC 网关（`10.138.0.1`）均被丢弃。
- **独立 Clash Meta 导出与实测**：新增 `python -m pvm.lab01 --workspace <path> export-clash` 导出独立分类配置（私钥仅由本机 DPAPI 读取写入私有目录），导入 Clash Verge Rev 实测外网访问正常，节点稳定转发 10.45 MiB 接收 / 22.18 MiB 发送。
- **资源基线与离线门禁**：`e2-micro` 运行平稳（负载 `0.00 / 0.10 / 0.13`，可用内存 550 MiB / 953 MiB，磁盘 15%，0 失败 systemd 单元，0 OOM）；WSL 隔离测试 `tests/test_lab01_deployer.py`、`tests/test_lab01_playbook.py` 及标准库用例共 64 passed, 1 skipped（含空对象、第二轮出口规则与 Clash 导出回归）。

### 后续运维待办
- WSL 临时 SSH 密钥授权将于 **2026-11-24 10:41:59（北京时间）** 到期，届时按需清理实例元数据公钥或切至 **OS Login + IAP**。
- 如长期使用 `vpn-lab-01`，建议评估预留 GCP 静态外部 IP，并按需放宽外层 `51820/UDP` 来源策略以兼容家庭宽带换 IP 或后续移动端（iPhone）多 Peer 接入。
