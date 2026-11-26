# Changelog

All notable changes to **Kestrel Crossing** will be documented in this file.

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
