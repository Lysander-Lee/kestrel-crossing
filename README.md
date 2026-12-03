<div align="center">
  <img src="desktop/src-tauri/icons/icon.png" width="88" alt="Kestrel Crossing" />
  <h1>Kestrel Crossing</h1>
  <p>
    <strong>跨平台个人多节点自建代理与 VPS 管理桌面应用（Windows / macOS）</strong>
  </p>
  <p>
    <a href="https://github.com/Lysander-Lee/kestrel-crossing/releases">
      <img src="https://img.shields.io/badge/Release-v0.2.1-0071e3?style=flat-square" alt="Release v0.2.1" />
    </a>
    <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-555555?style=flat-square" alt="Platform Windows and macOS" />
    <img src="https://img.shields.io/badge/Stack-Tauri%202%20%C2%B7%20Rust%20%C2%B7%20React%2019-2f6feb?style=flat-square" alt="Stack Tauri 2 Rust React 19" />
  </p>
  <p>
    <a href="#核心特性">核心特性</a> ·
    <a href="#界面预览">界面预览</a> ·
    <a href="#下载与快速开始">下载与快速开始</a> ·
    <a href="#技术栈与设计文档">技术栈与设计文档</a> ·
    <a href="#本地开发与离线验证">本地开发</a>
  </p>
  <br />
  <img src="docs/assets/screenshot-proxy.png" width="880" alt="Kestrel Crossing 内置代理界面预览" />
</div>

---

## 简介

**Kestrel Crossing** 是一款专为个人多节点自建网络场景打造的原生桌面应用，基于 **Tauri 2（Rust）** 与 **React 19** 构建。

它将 **VPS 节点部署与巡检、多协议配置收敛、可视化分流规则编排、多设备独立凭据管理、加密备份恢复** 以及 **开箱即用的内置桌面代理（Mihomo / TUN）** 整合进同一个控制面板，省去反复 SSH 登录服务器、手写 YAML/JSON 配置以及在多个第三方代理客户端之间来回切换的繁琐流程。

---

## 核心特性

- **开箱即用的内置代理与 TUN 模式**
  - 安装包内置经 SHA-256 校验的开源 **Mihomo (Clash.Meta)** 内核、`Country.mmdb` 以及 Windows **`wintun.dll`**，无需额外安装外部客户端即可直接连接。
  - 支持一键接管 **系统代理** 与 **TUN 透明代理**（自动排除 VPS 管理 IP 路由防环路，Windows 支持一键提权重启），并提供出站分组切换、延迟测速、实时连接诊断、崩溃自愈还原与原生系统托盘常驻控制。
- **多协议 VPS 节点自动化编排**
  - 通过纯 Rust 异步 SSH（严格钉扎 `ssh-ed25519` 主机公钥），一键在远端 Linux 服务器部署与收敛 **`VLESS + Reality`**、**`Hysteria2`**（`sing-box 1.14.5`）和 **`WireGuard`**（`nftables`）。
  - 支持按分组/地区管理节点、批量测速与带宽探测、Reality SNI 诊断以及 **R3 远端服务卸载回收**。
- **统一分流规则与多客户端导出**
  - 提供可视化 **5 阶段流量匹配管线** 与 **域名/IP 实时分流模拟器**，可按场景启用 AI 服务、流媒体、开发者服务、广告拦截及地区直连策略。
  - 规则修改后自动同步编译为 **Clash Meta (`.yaml`)**、**sing-box 1.14.5 (`.json`)** 与 **Shadowrocket (`.conf`)**，支持内置代理热重载、本机/局域网临时订阅以及客户端一键导入（Clash Verge、FlClash、Clash Mi、Hiddify、Sing-box）。
- **多设备独立凭据与权限隔离**
  - 支持设备与节点多对多绑定，为不同终端分配独立凭据（VLESS 独立 UUID、Hysteria2 独立密码、WireGuard 独立 Peer 且客户端私钥优先留在端侧）。
  - 支持单设备在线状态查看、凭据轮换、实时吊销与二维码 / 订阅快速分享。
- **本地优先的安全模型与可控变更**
  - **系统级密钥托管**：Windows 使用用户作用域 **DPAPI**、macOS 使用 **Keychain** 保存主密钥与敏感凭据，本地 SQLite 仅存储引用与公开指纹。
  - **期望状态与审批门禁**：遵循 *Desired State + Reconciliation* 模型，节点与凭据变更先生成带 SHA-256 摘要的确定性差异计划，人工确认后再执行；遇到未知写入结果自动触发只读复采保护。
  - **跨设备加密备份**：内置纯 Rust **`age`**（X25519 / 口令双模式）加密与 **`Ed25519`** 独立来源签名归档，支持沙箱恢复演练与跨设备恢复重封。
- **精致的现代桌面体验**
  - 遵循 Apple Liquid Glass 视觉规范，支持浅色 / 深色 / 跟随系统主题、**简体中文 / English** 双语切换，以及 GitHub Releases 自动更新检测与 SHA-256 安装包校验。

---

## 界面预览

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshot-proxy.png" alt="内置代理与出站管理" />
      <br />
      <sub><b>内置代理与出站管理</b> — 一键开启系统代理 / TUN 模式、切换出站与测速</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshot-nodes.png" alt="多协议 VPS 节点管理" />
      <br />
      <sub><b>多协议节点管理</b> — 按分组 / 地区管理 VLESS Reality、Hysteria2 与 WireGuard 节点</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshot-routing.png" alt="可视化分流规则与管线模拟" />
      <br />
      <sub><b>多客户端分流规则</b> — 5 阶段流量匹配管线、实时命中模拟与三端同步编译</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshot-devices.png" alt="多终端设备与独立凭据" />
      <br />
      <sub><b>终端设备管理</b> — 独立设备凭据分配、二维码分享、轮换与实时吊销</sub>
    </td>
  </tr>
</table>

---

## 下载与快速开始

### 1. 获取安装包

前往 [GitHub Releases](https://github.com/Lysander-Lee/kestrel-crossing/releases) 下载对应平台的最新安装程序（所有构建产物均附带 `.sha256` 校验文件）：

- **Windows**：`.exe`（NSIS 安装包）或 `.msi`
- **macOS**：`.dmg`

### 2. 三步上手

1. **添加服务器节点**：在「节点」页面填入 VPS 地址、协议类型（`VLESS + Reality` / `Hysteria2` / `WireGuard`）与 SSH 认证方式（支持托管密钥或自定义私钥）。
2. **生成并批准变更计划**：在「变更」页面确认节点配置差异后执行收敛，自动完成远端服务部署与指纹钉扎。
3. **开始连接**：在「代理」页面一键开启内置代理或 TUN 模式即可上网；如需在其他设备上使用，可在「设备」页面生成独立配置二维码或一键导入移动/桌面客户端。

---

## 技术栈与设计文档

| 层级 | 核心技术 |
| --- | --- |
| **桌面前端** | React 19, TypeScript, Tailwind CSS v4, Vite, Lucide Icons |
| **控制面后端** | Tauri 2, Rust, SQLite (`rusqlite`), `russh`, `age`, `ed25519-dalek`, `x25519-dalek`, `zeroize` |
| **内置本地代理** | Mihomo (Clash.Meta), `Country.mmdb`, Windows `wintun.dll`, Win32 / macOS 系统代理接管 |
| **远端 VPS 数据面** | `sing-box 1.14.5` (`VLESS + Reality` / `Hysteria2`), `WireGuard`, `nftables` |

更多版本记录与架构设计细节可参考：

- [更新日志 (CHANGELOG)](CHANGELOG.md) · [发布说明 (RELEASE_NOTES)](RELEASE_NOTES.md)
- [系统架构说明 (ARCHITECTURE)](docs/ARCHITECTURE.md) · [架构决策记录 (ADR-005 ~ ADR-009)](docs/adr/)

---

## 本地开发与离线验证

### 环境要求

- [Node.js](https://nodejs.org/) 22+
- [Rust](https://www.rust-lang.org/)（stable 工具链）与 [Tauri 2 系统依赖](https://v2.tauri.app/start/prerequisites/)
- Python 3.12+（仅运行远端 Agent 离线契约测试时需要）

### 常用命令

```bash
# 1. 安装前端依赖并执行类型检查
cd desktop
npm install
npm run typecheck

# 2. 启动纯前端演示模式（使用内置合成演示数据，不连接真实 VPS）
npm run dev

# 3. 启动完整的原生 Tauri 桌面开发窗口
npx tauri dev
```

```bash
# 4. 运行 Rust 控制面单元测试（仓库根目录执行）
cargo test --manifest-path desktop/src-tauri/Cargo.toml

# 5. 运行嵌入式远端 Python Agent 离线契约测试（不连接任何真实 VPS）
python desktop/tests/test_remote_agents.py
```

---

## 隐私与声明

- 所有节点凭据、SSH 密钥与设备配置均保存在本地系统安全存储与用户工作区中，应用本身不包含任何遥测或统计上报。
- 本项目仅作为个人自建服务器配置与代理桌面管理工具使用，请严格遵守所在地区法律法规及 VPS 服务商的使用条款。
