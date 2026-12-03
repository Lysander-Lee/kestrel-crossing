# Changelog

All notable changes to **Kestrel Crossing** will be documented in this file.

## [Unreleased]

## [0.2.2] - 2026-12-04

### Added
- **Multi-Controller Shared VPS & Server-Managed Keys (ADR-008)**: Upgraded embedded `sing-box` and `WireGuard` remote agents to Schema 2 (with seamless Schema 1 migration), keeping Reality/WireGuard/Hysteria2 server identity keys generated and persisted on the VPS while partitioning client credentials per controller (`controllers.<controller_id>`) with `flock` + CAS concurrency guards. Added SSH probe auto-discovery for incremental join (`join_existing`), startup remote observation, drift/key-change detection with explicit sync, and mandatory R3 second-confirmation gates (`rotate-server-key`, `revoke-remote`, `uninstall`) across UI, Rust backend, and remote agents.
- **Custom System Tray Popover & 3-State Visual Status**: Redesigned the desktop tray into a custom frameless popover with 3-state visual status badges and quick System Proxy / TUN controls.
- **Windows NSIS Overwrite Updater**: Added pre-install proxy process cleanup and seamless Windows NSIS overwrite installation support.
- **Dual-PC Loopback SSH E2E & 3-Protocol Live Verification**: Added an in-process `russh::server` loopback E2E test (`test_e2e_two_pcs_over_loopback_ssh_vless_and_wireguard`), a local sandbox agent runner, and an opt-in 3-protocol live verification suite (`live_verify_two_pcs_all_protocols`).

### Changed
- **Proxy Delay Probing & TUN Hot-Switch Performance**: Improved proxy latency probe accuracy, timeout diagnostics, and TUN hot-switch responsiveness.

### Fixed
- **SSH Session Keepalive & Fresh-Install Key Pinning**: Fixed `russh` session `inactivity_timeout` prematurely dropping long-running remote mutations (`keepalive_interval = 10s`, `keepalive_max = 3`), pinned newly generated server public keys on fresh installs over legacy specs, fixed `desired.revision` diff lookup (`owner.config.revision`), filtered placeholder `"未测速"` text in `ProxyView`'s header status bar, and polished `NodeDrawer` / `ChangesView` / `NodesView` typography and menu positioning.

## [0.2.1] - 2026-12-01

### Changed
- **Unified Accordion Outbound Control & Bidirectional Sync**: Refactored `ProxyView` default and scenario outbound groups into mutually-exclusive collapsible accordion cards with group filters and search (`>6` nodes), simplified secondary toolbar/action buttons to icon-only controls, switched `RoutingView` rule changes to debounced auto-save, and implemented bidirectional outbound sync between `RoutingView` and `ProxyView` across both Rust backend and React frontend.
- **Refined Desktop Controls & Localization**: Upgraded `--font-sans` / `--font-mono` stacks, extracted reusable searchable `PillSelect` component, split `ProxyCapsule` into independent System Proxy and TUN toggle switches, removed the decorative DPAPI/Keychain sidebar badge, updated device count badge to `active/total`, and adopted region-neutral copy with full `en-US` localization for scenario groups and timestamps.

### Fixed
- **Form Validation, Modal Stacking & Table Layout**: Added strict host/IP/required field validation and sample-fill helpers in `NodeModal` and `DeviceModal`, moved `<ToastHost />` above modal backdrops, fixed `1280×800` horizontal clipping in `NodesView` / `DevicesView`, ensured consistent SSH user fallback (`pvm`) in `NodeDrawer`, and fixed Windows CI PowerShell version conflicts in `desktop/scripts/fetch-mihomo.mjs` (`pwsh.exe`).

## [0.2.0] - 2026-11-30

### Added
- **Built-in Open-Source Mihomo Proxy, TUN Mode & System Tray**: Bundled official Mihomo sidecar, `Country.mmdb`, and `wintun.dll` in release installers (`desktop/scripts/fetch-mihomo.mjs`), added a dedicated default Proxy home deck with country flags, protocol/speed metrics, live System Proxy & TUN takeover pills, isolated `198.19.0.1/30` TUN subnet with automatic VPS management IP route exclusion, one-click admin relaunch for TUN, crash-safe OS system proxy snapshot/restore (`sysproxy-guard.json`), Win32 Job Object child cleanup, native Tauri 2 system tray, and automatic hot-reload on routing/node/plan changes.
- **Unified Multi-Client Routing Rules**: Added a canonical routing rule editor with visual 5-stage traffic pipeline, instant domain route simulator, inline domain-chip editing, presets, service groups, and compilers for **Clash Meta (`.yaml`)**, **sing-box 1.14.5 (`.json`)**, and **Shadowrocket (`.conf`)**, plus `?format=singbox` / `?format=shadowrocket-conf` subscription negotiation.
- **Multi-Protocol Per-Device Identity Management**: Added persistent many-to-many device-to-node binding with independent VLESS UUIDs, Hysteria2 passwords, and WireGuard multi-peer public keys (ADR-006 client-key custody preferred), upgraded embedded `sing-box` and `WireGuard` remote agents with multi-user / multi-peer convergence and single-device revoke isolation, and enabled per-device subscription / QR export.
- **Pure-Rust Encrypted Backups & Cross-Device Restore (ADR-006 / ADR-008)**: Implemented built-in `age` (X25519 + optional passphrase) encryption, independent Ed25519 source signing, SQLite Online Backup integrity checks, offline recovery kit export, isolated sandbox dry-run verification, and cross-device restore with target DPAPI/Keychain secret re-sealing.
- **Real Plan Diffs, Persisted Cancellation & Remote Uninstall**: Computed deterministic field-level plan `diffs` and UTC timestamps, persisted plan cancellation in SQLite (`POST /api/v1/plans/:digest/cancel`), exposed an R3 remote service uninstall action in `NodeDrawer`, and hid the unimplemented migration placeholder tab.
- **CI & Offline Agent Contract Tests**: Added `.github/workflows/ci.yml` (Windows + macOS typecheck, Rust tests, and Python offline agent tests).

### Fixed
- Automatically routed Mihomo's built-in `GLOBAL` group to `Personal VPN` so Global mode tracks the active outbound node immediately.
- Removed `,no-resolve` from `GEOIP,CN,DIRECT` in Clash YAML and switched primary DNS to domestic resolvers so Chinese `.com` domains route `DIRECT` cleanly without 5-second fallback timeouts.
- Fixed multi-user `validate_owned_files`, post-start readiness polling, and approved-baseline `pending.json` reconciliation in the embedded `sing-box` remote agent.

## [0.1.1] - 2026-11-26

### Fixed
- Launched client deep-link URIs (`clash://`, `flclash://`, `clashmi://`, `sing-box://`) directly from Rust using Windows `ShellExecuteW` so WebView2 URL normalization no longer inserts `/` before `?` and breaks Clash Verge auto-import.
- Added `served_count` tracking and standard YAML subscription headers (`Content-Disposition`, `profile-update-interval`) to the local temporary subscription server for accurate import status feedback.
- Added actionable fallback guidance when local `127.0.0.1` subscription fetches hit proxy `502 Bad Gateway` errors.

## [0.1.0] - 2026-11-26

### Added
- Native Tauri 2 (Rust) + Vite / Tailwind CSS v4 desktop control plane with Windows DPAPI secret custody.
- Multi-protocol VPS lifecycle orchestration supporting `VLESS + Reality`, `Hysteria2`, and `WireGuard`.
- Three persistent SSH authentication modes (`Unified pvm key`, `Dedicated private key`, `Password`) with Ed25519 host key pinning and Windows OpenSSH `ssh-keyscan` KEX fallback.
- Real-time latency / egress probing, immutable plan approval & reconciliation gates, age-encrypted workspace backups, and local Clash Verge / FlClash subscription server.
- Frameless integrated window chrome with collapsible sidebar, inset floating workspace canvas, and country-level region grouping.
- Appearance themes (`Light` / `Dark` / `System`), theme-adaptive Layered Relay icon, bilingual UI (`简体中文` / `English`), and GitHub Releases SHA-256 verified updater.
