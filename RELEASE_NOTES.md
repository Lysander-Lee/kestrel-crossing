## v0.2.1

### Improvements & Fixes
- **Proxy & Routing Experience**:
  - Redesigned **Proxy Outbounds** into mutually-exclusive collapsible accordion sections (`Default Outbound` expanded by default, scenario groups collapsible) with group filter pills, quick search for large node lists, and clean icon-only action buttons.
  - Enabled **bidirectional sync** between **Routing** scenario rules and **Proxy** outbound cards (with debounced auto-save in **Routing**).
  - Split the sidebar **Proxy Capsule** into independent **System Proxy** and **TUN** toggle switches and updated the **Devices** counter to `active/total`.
- **Forms, Layout & Localization**:
  - Replaced native dropdowns with a searchable `PillSelect` component, added host/IP/required validation and quick-fill examples to Node/Device modals, fixed toast z-index above modals, and prevented table action clipping at `1280×800`.
  - Updated copy to region-neutral wording, localized built-in scenario names and relative timestamps in `en-US`, and fixed Windows release packaging (`fetch-mihomo.mjs` `pwsh.exe`).

## v0.2.0

### Highlights
- **Built-in Open-Source Mihomo Proxy & TUN Mode (Zero-Import Desktop Experience)**:
  - Installers now bundle the official SHA-256-verified **Mihomo (Clash.Meta)** core, `Country.mmdb`, and Windows **`wintun.dll`** out of the box—no external Clash client required.
  - New default **Proxy** landing deck featuring active exit country flags, region/protocol/bandwidth metrics, one-click **System Proxy** & **TUN Mode** takeover pills (with isolated `198.19.0.1/30` subnet, automatic VPS management IP route exclusion, and one-click elevated relaunch), live connection diagnostics, crash-safe OS proxy restore, and native system tray support.
- **Unified Multi-Client Routing Rules**:
  - Visual 5-stage traffic pipeline, instant domain route simulator, inline domain-chip editing, and synchronized compilation to **Clash Meta (`.yaml`)**, **sing-box 1.14.5 (`.json`)**, and **Shadowrocket (`.conf`)** with automatic hot-reload into the built-in proxy.
- **Per-Device Independent Credentials (VLESS / Hysteria2 / WireGuard)**:
  - Many-to-many device-to-node binding with independent UUIDs, Hysteria2 passwords, and WireGuard peers (client-held private keys preferred), live single-device revoke isolation, and per-device subscription/QR export.
- **Pure-Rust Encrypted Backups & Cross-Device Restore (ADR-006 / ADR-008)**:
  - Built-in `age` (X25519 + optional passphrase) encryption, independent Ed25519 source signing, SQLite Online Backup verification, offline recovery kit export, isolated sandbox dry-run, and cross-device restore with target DPAPI/Keychain secret re-sealing.
- **Change Plan Closure & Remote Uninstall (R3)**:
  - Deterministic plan diffs, persisted plan cancellation, and R3 remote service uninstall directly from `NodeDrawer`.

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
