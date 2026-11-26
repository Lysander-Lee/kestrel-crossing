# Kestrel Crossing

基于 **Tauri 2（Rust）+ React 19 + TypeScript + Tailwind CSS v4** 构建的跨平台个人多节点 VPS 管理桌面应用，遵循 [ADR-005](docs/adr/ADR-005-state-management.md)–[ADR-009](docs/adr/ADR-009-desktop-architecture.md) 冻结安全契约与 Apple Liquid Glass 设计规范。

## 核心架构

- **桌面端控制面（`desktop/src-tauri/`）**：
  - `journal.rs`：SQLite 单权威写入账本（`attempts`、`approvals`）与 `reconcile_pending` 只读复采解锁。
  - `secrets.rs`：Windows 原生 DPAPI 密钥存储（`%LOCALAPPDATA%\PersonalVPNManager-secrets`）与内存零化（`zeroize`）、`x25519-dalek` Reality 密钥生成。
  - `workspace.rs`：节点规格、期望修订、不可变计划（SHA-256 摘要绑定）读写。
  - `ssh.rs`：严格钉扎 `ssh-ed25519` 主机公钥、零命令行秘密泄露的远程观测/部署调和通道（内置只读及收敛远端 Linux VPS Agent）。
  - `probe.rs`：物理出站网卡自动识别（绕过本机 TUN 环路）、隔离 Mihomo 测速（10 秒下载封顶）与 Reality SNI 诊断。
  - `clash.rs`：导出混排 Clash Meta（Mihomo）配置。
- **前端界面（`desktop/src/`）**：
  - React 19 + TypeScript + Tailwind CSS v4（`tokens.css` 单一 CSS 变量源）+ `lucide-react` 图标，完整实现节点增删改、只读观测、计划审批收敛与隔离测速。
- **远端 VPS 数据面**：零运行时依赖收敛 Linux 服务器上的 `sing-box`（`VLESS + Reality` / `Hysteria2`）与 `WireGuard` + `nftables`。

## 开发与验证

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

### 3. Rust 控制面单元测试与桌面应用调试启动

```powershell
# 运行 Rust 控制面单元测试
cargo test -j 1 --manifest-path desktop/src-tauri/Cargo.toml

# 启动原生 Tauri 桌面开发窗口
cd desktop
npx tauri dev
```
