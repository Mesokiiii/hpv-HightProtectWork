# Changelog

All notable changes to **HPW (`new_hpw`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-10

### Added
- **Minimize to Windows System Tray on Close:** Closing `hpw-ui.exe` (`✕` or `Alt+F4`) with `trayOnClose` enabled (default) automatically launches the ultra-lightweight native Win32 `hpw-tray.exe` (`< 1.5 MB` RAM) without any console flash and completely unloads WebView2 (`0 B` UI RAM).
- **Branded HPW Tray Icon:** `hpw-tray.exe` extracts and displays the real HPW icon from `hpw-ui.exe`.
- **Single-Click Tray Restore & Duplicate Guard:** Single left-click restores the HPW window immediately; duplicate tray instances are prevented via `FindWindowW`.

## [0.2.0] - 2026-12-10

### Added
- **WFP Kernel-Level Kill Switch & Lockdown Mode:** Real Wintun `NET_LUID`, dual-stack IPv4/IPv6 + DHCP + NDP + DNS/DoT/DoQ (ports 53/853) leak blocking, `xray.exe` AppId filtering, atomic `replace_live` transactions with zero leak window, dynamic per-session sublayer GUIDs, daemon liveness `watchdog`, and a UI **Lockdown** alert banner with instant Reconnect / Disable & Restore Internet actions.
- **Native Xray 26.11.9 TUN & Telegram Guard:** Integrated TUN gateway (`autoSystemRoutingTable`, `autoOutboundsInterface`, `autoSystemWfpBlockLeak`), Priority-0 routing rule for official Telegram CIDRs and domains ahead of `geoip:ru`, `routeOnly: true` sniffing, graceful `CTRL_BREAK_EVENT` shutdown, and 2000 ms A/B drain delay.
- **Settings V2 WAL Persistence:** `AppSettingsV2` (`lan_direct`, `dpi_fragment`, `ipv6`, `dns_servers`, `mtu`, `allow_lan`, `log_level`, routing presets) persisted in WAL and synchronized from Tauri UI through `hpwd` into `XrayRuntimeHints`.

### Security & UX
- Added Medium-IL MIC SACL (`S:(ML;;NW;;;ME)`) to Named Pipe IPC and session key handling.
- Switched `hpw-ui.exe` and `hpwd.exe` manifests to `asInvoker` with on-demand `runas` elevation only when required for TUN / Kill Switch.
- Improved `hpw-tray` (`tun_mode` persistence, `TUN_NEEDS_ADMIN`, `WM_TASKBARCREATED` icon recovery) and accurate `NetHeal` reporting.
- Verified 727 Rust files strictly `<= 150` lines and `381/381` unit tests passing with `-D warnings`.

## [0.1.0] - 2026-12-09

### Added
- Initial public release of the zero-dependency pure-Rust proxy/VPN client shell (`new_hpw`, `hpwd`, `hpw-tray`, `hpw-setup-stub`) and isolated Tauri v2 desktop frontend (`hpw-ui`).
- Multi-protocol support: VLESS (TCP / XHTTP / gRPC / WS / Reality), VMess, Trojan, Shadowsocks, Hysteria2, and native post-quantum hybrid tunnel (`X25519 + ML-KEM-1024 + Dual-AEAD`).
- Seamless A/B outbound switching and persistent Wintun TUN gateway with `new_hpw net-heal`.
- Post-quantum hybrid-signed auto-updater (`Ed25519 + WOTS+/Merkle`, dual `SHA3-512 + BLAKE3` digests, anti-downgrade SemVer) and Windows self-extracting SFX installer.
- Provider ecosystem (`partner-kit/`): encrypted/signed `newhpw://crypt1/` onboarding links, sandboxed `.hpwtheme` CSS/SVG bundles, signed `.hpwroute` split-routing rulesets, and scoped unlinkable HWID auth.

[0.2.1]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.2.1
[0.2.0]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.2.0
[0.1.0]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.1.0
