# Changelog

All notable changes to **HPW (`new_hpw`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-31

### Fixed
- **Xray 26.11.9 Startup Crash (`::ffff:` CIDRs):** Removed invalid IPv4-mapped IPv6 CIDRs (`::ffff:0:0/96`, `::ffff:127.0.0.0/104`, `::ffff:169.254.169.254/128`) rejected by Xray's `common/geodata` parser (`CIDR prefix length exceeds max 32`) in Proxy and TUN configs; fixed IPv6 `::/0` block placement ahead of catch-all rules, allowed UI `dnsMode` (`ipv4`/`ipv6`/`both`) in `XrayExtraOptions`, and preserved provider `freedom` `fragment` outbounds.
- **Cross-Origin Subscription HWID Redirects:** Preserved opt-in per-subscription `X-HWID` and `X-Device-*` headers across validated public `https://` redirects (e.g. `provider.pro/setup.php` -> `sub.panel.info`) while still stripping `Authorization`, `Proxy-Authorization`, `Cookie`, and `X-HPW-*`, fixing false `"Приложение не поддерживается"` stub responses on redirector-backed VPN panels.
- **Connect Screen Layout & UX:** Hid `#liveStats` while disconnected so the left column fits cleanly inside the default `1080×720` window without clipping bottom rows; refined `#quickRuBypassBtn` into a compact inline toggle that applies immediately while connected; fixed `#currentIp` visibility when ping is empty; removed duplicate/misleading subtitles on stub rows; clarified Kill Switch standby label when TUN mode is already selected.

## [0.3.0] - 2026-12-31

### Added
- **Full i18n Localization (`ru` / `en` / `zh-CN`):** 504 translated UI keys per language across 10 modular dictionaries (`<= 150` lines each), live zero-reload switching, localized pluralization, byte/speed/expiry formatting, and tray tooltips.
- **Quick "Bypass RU" Toggle:** One-click pill button (`Без RU` / `Bypass RU` / `绕过 RU`) on the main Connect screen switching `routingPreset` between `ru-direct` and `all`, plus a Settings toggle (`showRuBypassToggle`, default on) to hide or show it.
- **Live Traffic Telemetry & HWID Details:** Real-time `RX` / `TX` counters, current speed, and active connections in the Connect card; `hwidActive`/`hwidLimit` and `hwidResetUrl` inside `#hwidModal`; target host tooltips on subscription links.
- **Server-Side Import Preview:** Added `preview_import_uri` Tauri command and redacted `PendingImportDto` vault so raw URI credentials stay out of WebView.

### Security & Fixes
- **Comprehensive Audit Hardening:** Closed critical/high issues across GitHub Actions (`release.yml` script injection, WOTS+ stateless guard, archive SHA-256/Authenticode checks), Xray raw config sanitizer (strict ASCII allowlist against Unicode SimpleFold, `masterKeyLog`/`dialerProxy`/cycle/reserved-tag/inboundTag bypasses, DNS/balancer SSRF, TUN `::/0` leak block, Windows Job Object), WAL/Store (`append` rollback, tombstone ordering, `MAX_FIELD_LEN`, `route_bundle`), OS Net (WFP `CLEAR_ACTION_RIGHT`, scoped DHCPv4/NDP, `nftables` DNS/DoT ordering, `ProxyGuard::drop` restore, `NetHeal` safety, `tun_os` validation), Runtime/OS (page-isolated `LockedSecret`, sound `SpscRing`, `EventLoop` Shutdown delivery, `WINHTTP_OPTION_REDIRECT_POLICY` fix), Crypto (`FLAG_REKEY` DoS, `open_padded` `seq`, `MlKem1024Dk` FIPS 203 check, WOTS+ `used_mask` & CT signing, Ed25519 small-order rejection), Net/Routing (Wintun Authenticode/bounds, NAT fragmentation/FIFO/CSPRNG, HTTP smuggling, `geoip` prefix overflow, `::ffff:` CIDR matching), IPC (Named Pipe ACL/SQOS, Unix UDS/session key, `JsonVal::Float`/dup-key/NUL validation), Protocol/Updater (SSRF/DNS rebinding, `curl -q`, strict percent-decoding, PE `checked_add` + `WIN_CERTIFICATE`, atomic staging/rollback), Daemon/Binaries (`hpw-setup` ZIP overlap + image-path stop, atomic `sub_import`, `ReloadRoutes`, `secret_redact` IPv6), Theme Sandbox (CSS `var()`/`cross-fade()`/locks, strict SVG/PNG/WebP/WOFF2), Legacy Win32 UI (`Rc<RefCell>` + `catch_unwind`), and Tauri (`ping_probe` UTF-8/HTTPS/SSRF, `security-locks.css`).
- **Linux CI Compatibility:** Fixed `setsockopt` `extern` signature consistency (`*const c_void`) and unused `resolve_interface_alias` import on non-Windows targets.
- **Verification:** `413/413` Rust unit/integration tests pass (`393` root + `20` Tauri), `0` warnings, `0` files over `150` lines.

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
- Historical note (0.2.0): at release time, 727 Rust files met the `<= 150`-line target with `381/381` unit tests passing under `-D warnings`. Current CI enforces `<= 150` lines as a hard error across `src/` and `ui/hpw-ui/src-tauri/src/`.

## [0.1.0] - 2026-12-09

### Added
- Initial public release of the zero-dependency pure-Rust proxy/VPN client shell (`new_hpw`, `hpwd`, `hpw-tray`, `hpw-setup-stub`) and isolated Tauri v2 desktop frontend (`hpw-ui`).
- Active transport via Xray-core (`VLESS` TCP / XHTTP / gRPC / WS / Reality, `VMess`, `Trojan`, `Shadowsocks`); URI parsing added for `WireGuard`, `Hysteria2`, and `PqNative` (client tunnel launch planned/not yet enabled). Experimental PQ handshake/mux-echo daemon via `new_hpw --serve` (`X25519 + ML-KEM-1024 + Dual-AEAD`).
- Seamless A/B outbound switching and persistent Wintun TUN gateway with `new_hpw net-heal`.
- Post-quantum hybrid-signed auto-updater (`Ed25519 + WOTS+/Merkle`, dual `SHA3-512 + BLAKE3` digests, anti-downgrade SemVer; offline stateful signing required for `WOTS+` keys) and Windows self-extracting SFX installer.
- Provider ecosystem (`partner-kit/`): `newhpw://crypt1/` onboarding links (Tier A obfuscation + Ed25519 authenticity; Tier B PQ encryption for subscription payloads), sandboxed `.hpwtheme` CSS/SVG bundles, signed `.hpwroute` split-routing rulesets, and scoped unlinkable HWID auth.

[0.3.1]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.3.1
[0.3.0]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.3.0
[0.2.1]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.2.1
[0.2.0]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.2.0
[0.1.0]: https://github.com/Mesokiiii/hpv-HightProtectWork/releases/tag/v0.1.0
