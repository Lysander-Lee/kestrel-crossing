# Kestrel Crossing

基于 **Tauri 2（Rust）+ React 19 + TypeScript + Tailwind CSS v4** 构建的跨平台个人多节点 VPS 管理桌面应用，遵循 [ADR-005](docs/adr/ADR-005-state-management.md)–[ADR-009](docs/adr/ADR-009-desktop-architecture.md) 冻结安全契约与 Apple Liquid Glass 设计规范。

## 核心架构

- **桌面端控制面（`desktop/src-tauri/src/`）**：
  - `journal.rs`：SQLite 单权威写入账本（`attempts`、`approvals`），支持计划审批、持久化取消与 `reconcile_pending` 只读复采解锁。
  - `secrets.rs`：Windows 原生 DPAPI / macOS Keychain 主密钥保管与内存零化（`zeroize`）、`x25519-dalek` Reality 密钥生成。
  - `workspace.rs`：节点规格、期望修订、不可变计划（SHA-256 摘要绑定与确定性字段 `diffs`）读写。
  - `backup.rs`：纯 Rust 内置 `age`（X25519 / 口令双模式）+ `ed25519-dalek` 独立来源签名归档、SQLite Online Backup 一致性快照、沙箱恢复演练与跨设备恢复重封。
  - `devices.rs`：多对多设备级独立身份管理，支持全协议独立凭据（VLESS 多 UUID、Hysteria2 多用户密码、WireGuard 多 Peer 端侧公钥优先）及轮换/吊销联动节点修订。
  - `routing.rs` & `clash.rs` & `sub_server.rs`：统一分流规则模型（预设 + 场景组 + 自定义规则优先级），自动编译输出 **Clash Meta (`.yaml`)**、**sing-box 1.14.5 (`.json`)** 与 **Shadowrocket (`.conf`)**，并提供本机/局域网多格式协商订阅服务。
  - `proxy/`（`core.rs` / `runtime.rs` / `sysproxy.rs` / `tray.rs`）：策略 A 安装包内置开源 Mihomo Sidecar（附 `desktop/scripts/fetch-mihomo.mjs` 校验拉取脚本）、本地代理进程管理（Win32 Job Object 防僵尸进程、动态回环控制端口 + 随机 Bearer Secret、规则/节点热重载）、Windows Win32 / macOS 系统代理接管与崩溃自愈守卫，以及原生系统托盘常驻控制。
  - `ssh.rs` & `remote_scripts.rs`：纯 Rust 异步 `russh` 通道，严格钉扎 `ssh-ed25519` 主机公钥、零命令行秘密泄露的远程观测、多用户/多 Peer 收敛与 R3 卸载回收。
  - `probe.rs`：物理出站网卡自动识别（Windows / macOS 绕过 TUN 环路）、隔离 Mihomo 测速（10 秒下载封顶）与 Reality SNI 诊断。
- **前端界面（`desktop/src/`）**：
  - React 19 + TypeScript + Tailwind CSS v4（`tokens.css` 单一视觉变量源）+ `lucide-react` 图标，完整实现工作区概览、内置代理一键直连与实时连接诊断（`ProxyView` + 侧栏 `ProxyCapsule`）、节点管理与 R3 卸载、多节点设备管理、多客户端分流规则定制、变更计划审批以及加密备份恢复。
- **远端 VPS 数据面**：零运行时依赖收敛 Linux 服务器上的 `sing-box 1.14.5`（`VLESS + Reality` / `Hysteria2` 多用户）与 `WireGuard`（多 Peer）+ `nftables`。

## 开发与离线验证

### 1. 环境准备（Windows 非 C 盘路径示例）

```powershell
$env:RUSTUP_HOME = "E:\DevTools\Rust\rustup"
$env:CARGO_HOME = "E:\DevTools\Rust\cargo"
$env:CARGO_TARGET_DIR = "E:\DevTools\Rust\target\pvm-desktop"
```

### 2. 前端依赖与类型检查

```powershell
cd desktop
npm install
npm run typecheck
```

### 3. Rust 单元测试与远端 Agent 离线契约测试

```powershell
# 运行 Rust 控制面单元测试
cargo test -j 1 --manifest-path desktop/src-tauri/Cargo.toml

# 运行嵌入式远端 Python Agent 离线契约测试（不连接任何真实 VPS）
py -3.12 desktop/tests/test_remote_agents.py

# 启动原生 Tauri 桌面开发窗口
cd desktop
npx tauri dev
```
