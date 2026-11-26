## v0.1.1

### Fixes & Improvements
- **Reliable Client Deep-Link Import**: Replaced WebView navigation for `clash://`, `flclash://`, `clashmi://`, and `sing-box://` links with a native OS shell launch (`ShellExecuteW` on Windows), preventing URL path rewriting (`clash://install-config/?...`) that caused Clash Verge Rev to launch without importing.
- **Subscription Feedback & Headers**: Added `served_count` reporting and Clash-compatible `Content-Disposition` / `profile-update-interval` headers to the local temporary subscription endpoint.
- **502 Proxy Guidance**: Improved the 3.5s fallback message to surface local-loopback `502 Bad Gateway` causes and direct `.yaml` export guidance.

## v0.1.0

### Highlights
- **Native Rust Desktop Control Plane**: Built with Tauri 2, Windows DPAPI local secret custody, SQLite execution journal, and read-only reconciliation gates.
- **Multi-Protocol Orchestration**: Deploy, observe, probe, and import `VLESS + Reality`, `Hysteria2`, and `WireGuard` nodes with Clash Verge / FlClash / Hiddify / Sing-box support.
- **Flexible SSH Authentication**: Supports unified auto-generated `pvm` keys (with one-line cloud setup command), per-node custom private keys, and DPAPI-encrypted password authentication.
- **Refined Desktop Experience**: Frameless integrated window bar, collapsible sidebar, inset floating canvas, country-level region grouping, Light / Dark / System themes, theme-adaptive icon, and `简体中文` / `English` switching.
- **Verified Updates**: Automatic GitHub Releases detection and SHA-256 verified installer download.
