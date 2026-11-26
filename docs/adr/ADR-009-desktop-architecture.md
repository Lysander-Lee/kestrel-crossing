# ADR-009 跨平台桌面应用与控制面技术栈演进

状态：已批准（项目负责人明确授权；保留 ADR-005 至 ADR-008 全部冻结约束不变）。

## 决策内容

将桌面端与本地控制面从单文件 WebUI + 外部 CLI 胶水脚本演进为跨平台原生桌面架构，具体选型如下：

1. **桌面壳与本地控制面**：采用 **Tauri 2 + Rust（Tokio 异步运行时）**，面向 Windows（`.msi` / `.exe`）、macOS（`.dmg` / `.app`）和 Linux（`.AppImage` / `.deb`）分发单包桌面应用。
   - **SSH 适配器**：采用纯 Rust 异步 `russh`，移除对宿主机 `ssh.exe` / `ssh-keyscan.exe` 的强依赖，避免 Windows OpenSSH 历史兼容性与编码差异问题。
   - **系统安全存储与敏感资产（ADR-006）**：原生对接 Windows DPAPI、macOS Keychain 与 Linux Secret Service，内存中秘密切片使用 `zeroize` 及时擦除；跨设备离线归档继续使用 `age` 规范与独立来源签名。
   - **本地账本与门禁（ADR-005）**：内嵌 SQLite（`rusqlite`）维护 `attempts` / `approvals` 单权威写入事务，保持与现有工作区文件与库表格式兼容，防止未知结果重试。
   - **网卡路由感知与隔离测速**：通过原生操作系统网络接口查询确定物理默认网关出口网卡以绕过本机 TUN 环路，结合异步 HTTP 测速流控与 Tauri Event 实时推进度，不再调用 `powershell.exe` 或阻塞主交互循环。
2. **前端界面层**：采用 **React 19 + TypeScript + Vite + Tailwind CSS v4**。
   - 遵循 `apple-liquid-glass` 设计规范：以 `tokens.css` 的 CSS 自定义属性作为单一视觉事实源（冷灰底色 `#f5f5f7`、统一白面板 + `rgba(0,0,0,0.07)` 细分割线、仅在粘性导航 / 浮层 / CTA 区域使用毛玻璃、系统字体栈与 `tabular-nums` 数字对齐）。
   - 不引入重型组件库，使用无样式可访问原语与 `lucide-react` 线框图标。
   - 遵循 `frontend-design-direction` 六态契约（`loading` / `empty` / `error` / `partial` / `success` / `permission`），通过受控状态模型清晰暴露加载进度、安全门禁锁定边界与只读复采恢复路径。
3. **远端 VPS 收敛 Agent**：保持零运行时依赖设计，继续落实已被真实环境验证的协议收敛规则（如默认 Reality SNI `www.apple.com`、`nftables` 易变包字节计数器归零、配置原子替换与校验失败自动回滚）。

## 备选方案评估

| 方案 | 优势 | 未选原因 |
|---|---|---|
| 继续使用 Python 本地 HTTP 服务 + `.bat` | 原型迭代快、现代码可直接运行 | 普通用户分发成本高（依赖 Python 环境），同步阻塞请求与外部进程（`ssh.exe`/`powershell.exe`）兼容性脆弱 |
| Wails（Go 后端）+ TypeScript | Go 原生 `crypto/ssh` 与 VPN 生态同源，开发效率高 | 暂不内嵌 `sing-box`/`mihomo` Go 内核；桌面系统插件、托盘细节与前端桥接体验弱于 Tauri 2 |
| Electron / Node.js 全栈 | 前后端同语言，桌面生态成熟 | 安装包体积大、内存占用高；系统安全存储与底层网络控制仍需大量原生绑定 |

## 兼容与安全影响

- **冻结约束零破坏**：完全遵循 [ADR-005](ADR-005-state-management.md)（期望与观察分离、不可变计划、摘要审批、未知结果暂停）、[ADR-006](ADR-006-secret-management.md)（系统安全存储、客户端私钥本地保管、SQLite 仅存引用与公开指纹）、[ADR-007](ADR-007-migration-policy.md)（并行迁移与人工切换签收）以及 [ADR-008](ADR-008-multi-device.md)（单权威写入）。
- **工作区数据平滑兼容**：Rust 控制面延续 `nodes-attempts.sqlite3`（`attempts`、`approvals`）与节点目录结构，现有工作区无需手工重建即可读写与对账。
- **双端开发期并行**：Vite 前端通过统一传输层在 Tauri 2（`invoke`）与浏览器联调模式（`/api/v1` 代理）间切换，确保渐进替换期间前端与现有 `pvm/` 控制面保持对等。

## 回退策略

在 `desktop/` 完整覆盖现有节点收敛、只读复采解锁、隔离测速、Clash 订阅导出与加密备份并完成跨平台验收前，完整保留根目录 `pvm/` Python 实现作为基线与回退路径；如桌面端重构期间出现阻塞问题，可随时切回 `start_pvm.bat` 启动 Python 控制面。

## 验证方法

- **前端类型与规范门禁**：运行 `tsc --noEmit` 验证类型安全；对照 `apple-liquid-glass` 自检项与 `frontend-design-direction` 多视口检查渲染与六态覆盖。
- **后端契约一致性验证**：`cargo test`（Rust `NodeJournal`、计划摘要与状态机测试，在安装 Rust 工具链后执行）与现有 `pytest` / `unittest` 回归测试并跑对齐。

## 旧版原型退役记录

已完成 Rust 控制面全量能力对齐（含 `ssh.rs`、`clash.rs`、`secrets.rs`、`workspace.rs`、`probe.rs`、`journal.rs` 以及前端完整节点增删改界面）与远端代理内置（`desktop/src-tauri/agents/`），正式清理移除根目录遗留 Python 原型代码与环境文件（`pvm/`、`tests/`、`.venv/`、`requirements*.txt`、`.python-version`、`start_pvm.bat`）。
