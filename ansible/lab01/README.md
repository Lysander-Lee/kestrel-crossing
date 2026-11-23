# LAB-01 首轮隧道演练

LAB-01 是非生产节点。首轮验收范围为一个测试 peer 与节点隧道地址之间的通信。GCE 实例级转发和 Linux IPv4 转发均保留关闭，公网出口和 NAT 另行审批。

## 在 Linux 或 WSL 中运行

需要 Python 3.12 和 Ansible Core。测试使用 `ansible-core 2.19.9`。从仓库根目录运行。临时目录必须由当前用户拥有，权限为 `0700`。

```bash
fixture=$(mktemp -d /tmp/pvm-lab01-XXXXXXXX)
playbook=ansible/lab01/playbook.yml
ansible-playbook -i localhost, "$playbook" --syntax-check
ansible-playbook -i localhost, "$playbook" -e "lab01_fixture_dir=$fixture lab01_action=install"
ansible-playbook -i localhost, "$playbook" -e "lab01_fixture_dir=$fixture lab01_action=install"
ansible-playbook -i localhost, "$playbook" -e "lab01_fixture_dir=$fixture lab01_action=verify"
ansible-playbook -i localhost, "$playbook" -e "lab01_fixture_dir=$fixture lab01_action=uninstall"
ansible-playbook -i localhost, "$playbook" -e "lab01_fixture_dir=$fixture lab01_action=uninstall"
python -m pytest -q tests/test_lab01_playbook.py
```

相同修订的第二次安装和第二次卸载应为 `changed=0`。验收用例覆盖启动失败回退、结果未知时暂停、配置漂移和非本地目标拒绝。

此入口只在本地临时目录模拟包、服务和配置状态。WireGuard 模板预置无效的私钥占位符，严禁向演练入口传入真实密钥。Windows 工作盘若无法被 WSL 直接读取，可在项目允许的 Linux 工作区运行以上命令。

结果未知时将保留 `pending-operation`，包括变更前与预期文件摘要。核验、安装和卸载均暂停，保留现场供人工核对。当前演练入口没有自动恢复动作。

已在 WSL 的两个隔离 Linux 网络命名空间用 Ubuntu WireGuard 工具和 nftables 1.0.9 实测模板。临时测试 peer 握手成功，隧道 ICMP 双向有流量，目标 TCP 监听被拦截。规则连续应用两次后仍保留无关表，移除实验表后该表仍存在。原生验证覆盖这两个模板和 WSL 内核行为，实机 systemd 自启、GCP 网络路径和 Ubuntu GCP 内核仍待后续验收。

## 实机验收准备

核对 GCE 稳定实例 ID、公网 Endpoint、测试客户端公网来源 CIDR、SSH 主机指纹，以及来宾机防火墙和持久化规则的所有权。计划摘要绑定这些基线、配置修订和首轮操作范围。批准后仍需重新核验。

候选实机入口为 `python -m pvm.lab01`，`deploy.yml` 由该入口调度。云端放行由操作员按独立获批计划执行。真实握手、隧道往返流量、管理端离线后重连、经批准重启后的自启、原有 SSH 通路及卸载效果均待实机验收。操作范围、输入和签收条件见 [LAB-01 首轮单客户端部署计划](../../docs/LAB_01_DEPLOY_PLAN.md)。
