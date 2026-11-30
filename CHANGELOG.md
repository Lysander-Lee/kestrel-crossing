# Changelog

All notable changes to **Kestrel Crossing** will be documented in this file.

## [Unreleased]

### Added
- **Real Plan Diffs, Persisted Cancellation & Remote Uninstall (Stage 1)**: Computed deterministic field-level plan `diffs` and UTC timestamps for `install` / `uninstall` plans, persisted plan cancellation in SQLite (`POST /api/v1/plans/:digest/cancel`), exposed an R3 remote service uninstall action in `NodeDrawer`, and hid the unimplemented migration placeholder tab.
- **Pure-Rust Encrypted Backups & Cross-Device Restore (Stage 2, ADR-006 / ADR-008)**: Implemented built-in `age` (X25519 + optional passphrase) encryption, independent Ed25519 source signing, SQLite Online Backup integrity checks, offline recovery kit export, isolated sandbox dry-run verification, and cross-device restore with target DPAPI/Keychain secret re-sealing.
- **Multi-Protocol Per-Device Identity Management (Stage 3)**: Added persistent many-to-many device-to-node binding with independent VLESS UUIDs, Hysteria2 passwords, and WireGuard multi-peer public keys (ADR-006 client-key custody preferred), upgraded embedded `sing-box` and `WireGuard` remote agents for multi-user / multi-peer convergence with backward-compatible defaults, and enabled per-device subscription / QR export.
- **Unified Multi-Client Routing Rules (Stage 4)**: Added a canonical routing rule editor (presets, service groups, custom rule priority & batch paste) compiling to **Clash Meta (`.yaml`)**, **sing-box 1.14.5 (`.json`)**, and **Shadowrocket (`.conf`)**, plus `?format=singbox` / `?format=shadowrocket-conf` negotiation in the local subscription server.
- **Built-in Open-Source Mihomo Proxy & System Tray (`src/proxy/`)**: Added Strategy A bundled Mihomo sidecar resolution & SHA-256 verified installer (`desktop/scripts/fetch-mihomo.mjs` wired into `release.yml`), crash-safe OS system proxy management (`sysproxy-guard.json` snapshot/restore on Windows Win32 Registry & macOS `networksetup`), Win32 Job Object child cleanup, native Tauri 2 system tray, automatic hot-reload on routing/node/plan updates, `ProxyView` outbound/connection diagnostics, and sidebar quick-toggle capsule.
- **CI & Offline Agent Contract Tests**: Added `.github/workflows/ci.yml` (Windows + macOS typecheck, Rust tests, and Python offline agent tests).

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
