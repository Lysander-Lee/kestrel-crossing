# Personal VPN Manager

M1 离线模拟器。命令只操作本地 SQLite 和合成适配器文件。请使用测试数据以及 `.invalid` 域名。项目设计和后续任务见 [M1 实施计划](docs/IMPLEMENTATION_PLAN.md)，实测和待验证范围见 [M1 离线开发验收](docs/M1_VALIDATION.md)。

## Windows 管理端原型

在项目根目录运行以下命令，窗口会直接显示合成数据。演示模式只需要带 Tcl/Tk 的 Python 3.12。

```powershell
py -3.12 -B -m pvm.desktop
```

左侧可切换工作区、节点和计划。选择一条计划可查看修改前后的字段以及执行结果。「打开工作区」可查看现有离线工作区，使用下方快速体验中的虚拟环境和依赖。也可在启动时指定目录。

```powershell
& .\.venv\Scripts\python.exe -B -m pvm.desktop --workspace $workspace
```

界面只展示已有数据，写入资格是当前账本状态的提示。打开 M1 模拟工作区时 SQLite 可能创建读取 WAL 所需的辅助文件；打开 LAB-01 私有工作区时以只读方式展示公开观测与审批账本，不访问任何私钥。如需将 LAB-01 节点作为独立分类导入 Clash Meta（Mihomo），可在私有工作区运行 `py -3.12 -B -m pvm.lab01 --workspace <path> export-clash`。VPN 连接继续使用你自己的连接软件。

## Windows 快速体验

在项目根目录运行。验证基线为 Python 3.12.10。首次安装依赖可使用 PyPI 已发布的 wheel，也可从本地 wheel 目录安装。

```powershell
py -3.12 -m venv .venv
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install --only-binary=:all: -r requirements.txt
& $python -B -m pvm --help

$workspace = Join-Path ([IO.Path]::GetTempPath()) ("pvm-demo-" + [guid]::NewGuid())
& $python -B -m pvm --workspace $workspace init
$fixture = Join-Path $workspace 'desired.json'
@{
    enabled = $true
    peers = @('phone', 'desktop')
    endpoint = 'vpn.example.invalid:51820'
    identity = 'synthetic-public-id'
} | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath $fixture

& $python -B -m pvm --workspace $workspace desired node-a $fixture --previous 0
$plan = & $python -B -m pvm --workspace $workspace plan node-a | ConvertFrom-Json
& $python -B -m pvm --workspace $workspace execute $plan.id
& $python -B -m pvm --workspace $workspace status
```

修改已有期望时，`--previous` 使用上次看到的修订。R2 变更在 `execute` 前需要使用 `approve PLAN_ID --digest DIGEST --resource RESOURCE` 确认。结果待定时用 `resume PLAN_ID` 读取证据。只有能证实请求从未提交时才可显式使用 `resume PLAN_ID --retry`。CLI 退出码 2 表示参数或执行条件错误，3 表示暂停或切换阻断，0 表示命令正常完成。

`seed-provider`、`seed-dns` 和 `migration --help` 用于模拟节点切换、逐客户端回执、回滚、留存和两次销毁确认。必须先为源和目标各执行一次 `desired` → `plan` → `execute`，模拟 DNS 初始指向源节点。客户端回执仅为合成证据。`snapshot` 生成单独的 SQLite 快照，`inspect-snapshot` 只读验证副本的完整性、外键和 schema 版本。

## Windows 本地交接门禁

开展本地交接前，先用 `Handoff.establish` 在独立目录中建立合成交接账本，再为仍处于活动代际的源工作区登记绑定。

```powershell
& $python -B -m pvm --workspace $workspace --device source-device bind-authority --ledger $ledgerPath --project $projectId
```

`--device` 须与初始化工作区和账本记录一致。绑定保存在工作区旁及库内，账本记录该代际唯一可写的工作区。登记后，账本缺失、退役、待激活、设备或代际不符，以及绑定信息不一致都会阻止 CLI 写入。状态仍可只读查看。恢复同一路径的旧 SQLite 会保留外部绑定，写入资格依旧以账本为准。

该功能适用于同一台 Windows 上受信任的本地目录。独立账本的签发及候选库激活仍由交接接口处理。整盘复制和跨设备的写入权隔离需要单独验证。

## 通用多节点管理与 Clash 同步

`python -m pvm.nodes` 支持通过系统自带原生 OpenSSH（无需 WSL 或 Ansible）管理任意 Ubuntu 22.04/24.04 或 Debian 12 VPS，并自动分配隧道子网、托管 DPAPI 密钥、探测公网出口网卡以及聚合导出 Clash Meta（Mihomo）配置。

```powershell
# 只读导入已有的 LAB-01 节点
py -3.12 -B -m pvm.nodes --workspace $multiWs import-lab01 --from $lab01Ws

# 快速登记新节点（自动分配子网与密钥，支持 --fetch-host-key 扫描 Ed25519 指纹）
py -3.12 -B -m pvm.nodes --workspace $multiWs add --name jp-tokyo-01 --endpoint 203.0.113.50 --provider vultr --region Tokyo --fetch-host-key

# 观测 → 计划 → 批准 → 应用
py -3.12 -B -m pvm.nodes --workspace $multiWs observe jp-tokyo-01 --identity-file $sshKey
py -3.12 -B -m pvm.nodes --workspace $multiWs plan jp-tokyo-01 install
py -3.12 -B -m pvm.nodes --workspace $multiWs approve jp-tokyo-01 <PLAN_SHA256>
py -3.12 -B -m pvm.nodes --workspace $multiWs apply jp-tokyo-01 <PLAN_SHA256> --identity-file $sshKey

# 导出多节点独立 Clash 配置，或启动仅限 127.0.0.1 带随机令牌的临时订阅服务
py -3.12 -B -m pvm.nodes --workspace $multiWs export-clash
py -3.12 -B -m pvm.nodes --workspace $multiWs serve-clash

# 原地更新节点 IP/策略（自动递增修订号）或零影响隔离测速
py -3.12 -B -m pvm.nodes --workspace $multiWs update jp-tokyo-01 --endpoint 203.0.113.99
py -3.12 -B -m pvm.nodes --workspace $multiWs probe jp-tokyo-01
```

使用 `py -3.12 -B -m pvm.desktop --workspace $multiWs` 打开多节点工作区后，也可直接在工具栏及节点页点击「新增节点」「编辑节点」「隔离测速」「本机订阅」或「导出 Clash 配置」。

## 本地验证

```powershell
& $python -m pip install --only-binary=:all: -r requirements-dev.txt
& $python -B -m pytest -p no:cacheprovider
```
