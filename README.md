<div align="center">

<img src="assets/logo.png" alt="HPW Logo" width="112" height="112" />

# HPW (`new_hpw`)

**Zero-dependency pure-Rust proxy & VPN client shell** with an ephemeral Tauri v2 desktop UI, kernel-level WFP Kill Switch, persistent Wintun TUN gateway, seamless A/B switching, and post-quantum cryptography.

<p>
  <b>English</b> ·
  <a href="README.ru.md">Русский</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest">
    <img src="https://img.shields.io/github/v/release/Mesokiiii/hpv-HightProtectWork?style=for-the-badge&color=84cc16&labelColor=111815" alt="Latest Release" />
  </a>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/releases">
    <img src="https://img.shields.io/github/downloads/Mesokiiii/hpv-HightProtectWork/total?style=for-the-badge&color=22c55e&labelColor=111815" alt="Total Downloads" />
  </a>
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Mesokiiii/hpv-HightProtectWork/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=111815" alt="CI Status" />
  </a>
  <img src="https://img.shields.io/badge/core%20deps-0%20crates-a3ff12?style=for-the-badge&labelColor=111815" alt="Zero Core Dependencies" />
  <a href="LICENSE">
    <img src="https://img.shields.io/github/license/Mesokiiii/hpv-HightProtectWork?style=for-the-badge&color=38bdf8&labelColor=111815" alt="MIT License" />
  </a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-6366f1?style=for-the-badge&labelColor=111815" alt="Windows and Linux" />
</p>

<p>
  <a href="#download">Download</a> ·
  <a href="#why-hpw">Why HPW</a> ·
  <a href="#supported-protocols--features">Protocols</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="partner-kit/README.md">Partner Kit</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="https://github.com/Mesokiiii/hpv-HightProtectWork/discussions">Discussions</a>
</p>

</div>

> [!IMPORTANT]
> **HPW is not a VPN service.** It is a client shell (wrapper) only — it does not provide, sell, or bundle any servers, subscriptions, or network access. The application works exclusively with configurations supplied by the user or third-party infrastructure.

---

## Why HPW?

Most desktop proxy/VPN clients keep a heavy Electron or WebView process running permanently in RAM and depend on hundreds of third-party crates. **HPW (`new_hpw`)** is engineered from the ground up for minimal attack surface, zero leak windows, and near-zero background memory footprint:

| Capability | HPW Engineering Standard |
|---|---|
| **Zero-Dependency Core** | Root `Cargo.toml` has an **empty `[dependencies]` table** (`std` + raw OS FFI only). The Tauri v2 UI lives in an isolated `[workspace]`. |
| **0 B Idle UI RAM** | Closing the desktop window unloads WebView2 completely (`0 B` UI RAM) and hands off to a native Win32 tray binary (`hpw-tray.exe`, `< 1.5 MB` RAM) with single-click restore. |
| **WFP Kernel Kill Switch & Lockdown** | Real Wintun `NET_LUID`, dual-stack IPv4/IPv6 + DNS/DoT/DoQ (53/853) + DHCP/NDP leak blocking, `xray.exe` AppId rules, atomic `replace_live` transitions, watchdog, and UI **Lockdown** banner. |
| **Seamless A/B Switching & Wintun TUN** | Background daemon (`hpwd`) performs atomic outbound cutovers with native Xray-core TUN, Priority-0 **Telegram Guard**, DPI fragmentation, and self-healing `new_hpw net-heal`. |
| **Post-Quantum Cryptography** | Pure-Rust `ML-KEM-1024 + X25519 + Dual-AEAD` experimental handshake/echo daemon (`--serve`) and `Ed25519 + WOTS+/Merkle` offline-signed auto-updates (`SHA3-512 + BLAKE3`, strict anti-downgrade SemVer). |
| **Auditable Modular Codebase** | Strictly decomposed architecture (`<= 150` lines per `.rs` file) enforced as a hard gate in CI with zero compiler warnings (`-D warnings`). |

---

## Download

Official signed release binaries are published at **[GitHub Releases](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest)**:

| Asset | Platform | Description |
|---|---|---|
| [`hpw-setup-win64.exe`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/hpw-setup-win64.exe) | Windows x64 | Self-extracting installer & in-place upgrader (on-demand UAC, `newhpw://` protocol registration, Desktop & Start Menu shortcuts) |
| [`hpw-win64-portable.zip`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/hpw-win64-portable.zip) | Windows x64 | Portable archive — extract and run `hpw-ui.exe` with no installation |
| [`hpw-linux-x86_64.tar.gz`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest) | Linux x86_64 | Static `musl` binaries (`new_hpw`, `hpwd`) |
| [`manifest.nhpwsig`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/manifest.nhpwsig) | All | Post-quantum hybrid-signed release manifest (`Ed25519` + `WOTS+/Merkle`) |
| [`SHA256SUMS.txt`](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/SHA256SUMS.txt) | All | SHA-256 checksums for all release assets |

---

## Supported Protocols & Features

- **Active Transport (Xray-core):** `VLESS` (TCP / XHTTP / gRPC / WebSocket / **XTLS Reality**), `VMess`, `Trojan`, `Shadowsocks`
- **Planned / Not Yet Enabled Transports:** URI parsers exist for `PqNative`, `WireGuard`, and `Hysteria2`, but live client tunnel launching for these kinds is planned and not yet enabled in `hpwd`.
- **Experimental PQ Daemon (`--serve`):** Pure-Rust `X25519 + ML-KEM-1024 + Dual-AEAD` (`new_hpw --serve <bind_addr> <psk_hex>`) currently operates as an experimental post-quantum handshake and mux/echo daemon rather than a full production exit gateway.
- **Tunnel & Routing:** Native Xray-core TUN (`wintun.dll`), System Proxy mode, split routing (`geoip` / `geosite` / signed `.hpwroute`), Priority-0 Telegram Guard, LAN bypass, DPI fragmentation, custom DNS & MTU
- **Leak Protection:** Windows Filtering Platform (WFP) kernel-level Kill Switch with atomic server switching (`replace_live`) and crash-safe **Lockdown** mode
- **Provider & Partner Ecosystem ([`partner-kit/`](partner-kit/README.md)):** Ready-to-use integration for **Remnawave, Marzban, PasarGuard, and 3x-ui** with `HPW-Crypt v1` deep-links (`newhpw://crypt1/`), CSS/SVG sandboxed `.hpwtheme` themes, signed `.hpwroute` rulesets, and per-provider unlinkable scoped HWID authentication. **Security model:** Tier A (`crypt1`) provides compact link **obfuscation + Ed25519 authenticity** (it does *not* provide confidentiality against reverse engineering of the client binary's compile-time epoch key); full post-quantum confidentiality for subscription payloads is provided by **Tier B** (`ML-KEM-1024 + X25519`).

---

## Architecture

```mermaid
flowchart LR
    UI["hpw-ui.exe (Tauri v2, 0 B idle RAM)"] -->|"Named Pipe IPC (MIC SACL)"| Daemon["hpwd (Zero-Dep Rust Daemon)"]
    Tray["hpw-tray.exe (Win32, < 1.5 MB RAM)"] -->|"Named Pipe IPC"| Daemon
    CLI["new_hpw CLI"] --> Daemon
    Daemon -->|"Atomic replace_live"| WFP["WFP Kill Switch & Lockdown"]
    Daemon -->|"A/B Outbound Switch"| Core["Xray-core TUN / Native PQ Tunnel"]
    Core -->|"Persistent Wintun"| Net["Encrypted Outbound"]
    Updater["PQ Auto-Updater (Ed25519 + WOTS+/Merkle)"] -->|"SFX Verify & Upgrade"| Daemon
```

- **Zero-Dependency Core Engine:** Root `Cargo.toml` has an empty `[dependencies]` table (`std` + raw OS FFI only). The Tauri v2 desktop UI (`ui/hpw-ui/src-tauri`) is isolated in its own `[workspace]` so UI crates never pollute the core engine.
- **Hardened IPC & Least Privilege:** `hpw-ui.exe` and `hpwd.exe` run as `asInvoker` with on-demand `runas` elevation only when needed for TUN/Kill Switch, communicating over Named Pipes protected by a Medium-IL MIC SACL (`S:(ML;;NW;;;ME)`).
- **Post-Quantum Hybrid-Signed Auto-Updater:** Release manifests are signed with `Ed25519 + WOTS+/Merkle`, pinned to a compile-time trust anchor, verified with dual `SHA3-512 + BLAKE3` asset digests and strict anti-downgrade SemVer policy. Windows upgrades execute via a self-contained SFX runner so future architecture changes remain upgradable in place while preserving user data.

---

## Build from Source

### Windows (x86_64)

Prerequisites: Rust stable toolchain (`rustup`) and Visual Studio C++ Build Tools.

```powershell
# Run core library unit tests
cargo test --lib

# Build core binaries (new_hpw.exe, hpwd.exe, hpw-tray.exe, hpw-setup-stub.exe)
cargo build --release --bins

# Build isolated Tauri v2 desktop UI (hpw-ui.exe)
cargo build --release --manifest-path ui/hpw-ui/src-tauri/Cargo.toml
```

### Linux (x86_64 static `musl`)

```bash
sudo apt-get update && sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl

cargo test --lib
cargo build --release --target x86_64-unknown-linux-musl --bin new_hpw --bin hpwd
```

---

## Signing & Releases

<details>
<summary><strong>Local Windows SFX Packaging, Post-Quantum Manifest Signing & GitHub Actions Secrets</strong></summary>

### Local Windows SFX & Portable Packaging

Stage `hpw-ui.exe`, `hpwd.exe`, `hpw-tray.exe`, `new_hpw.exe`, `xray.exe`, `geoip.dat`, `geosite.dat`, and `wintun.dll` into `stage_dist/`, then pack the self-extracting installer and portable ZIP:

```powershell
target\release\new_hpw.exe release pack-sfx `
  --stub target\release\hpw-setup-stub.exe `
  --dir stage_dist `
  --out release_out\hpw-setup-win64.exe `
  --zip-out release_out\hpw-win64-portable.zip

# Verify embedded payload integrity
release_out\hpw-setup-win64.exe --verify-only
```

If Authenticode signing is used, sign the individual EXEs in `stage_dist/` before `pack-sfx`, and sign `release_out\hpw-setup-win64.exe` **after** `pack-sfx` (re-running `--verify-only` afterward).

### Post-Quantum Manifest Signing

Generate an offline hybrid signing key (`Ed25519 + WOTS+/Merkle`) once, then sign `manifest.nhpwsig` from the final release assets:

```bash
# One-time offline key generation (keep private key out of git!)
new_hpw release keygen --out /path/to/hpw_release_key.json

# Sign release manifest
new_hpw release sign \
  --key /path/to/hpw_release_key.json \
  --version 0.3.0 \
  --channel stable \
  --base-url "https://github.com/Mesokiiii/hpv-HightProtectWork/releases/download/v0.3.0" \
  --asset release_out/hpw-setup-win64.exe \
  --asset release_out/hpw-win64-portable.zip \
  --asset release_out/hpw-linux-x86_64.tar.gz \
  --out release_out/manifest.nhpwsig
```

### Automated GitHub Actions Releases

Pushing a version tag (`git tag v0.3.0 && git push origin v0.3.0`) or triggering the **Release** workflow manually (`workflow_dispatch` with a `version` input) builds Windows and Linux artifacts and publishes a GitHub Release via [`.github/workflows/release.yml`](.github/workflows/release.yml).

> [!WARNING]
> **Sign `manifest.nhpwsig` offline.** `WOTS+ / Merkle` signing keys are strictly stateful (one-time leaves). Do **not** store an immutable `HPW_RELEASE_KEY_JSON` in GitHub Actions secrets — reusing the same leaf index across releases breaks post-quantum unforgeability. By default, CI skips manifest signing so you can download the published assets, run `new_hpw release sign` offline with a stateful key, and attach `manifest.nhpwsig` to the release.

| Optional CI Secret / Var | Purpose |
|---|---|
| `WINDOWS_CERT_PFX_B64` | Base64-encoded CA Authenticode `.pfx` certificate (enables `signtool.exe` signing of staged EXEs and `hpw-setup-win64.exe` using `https://timestamp.digicert.com`) |
| `WINDOWS_CERT_PASSWORD` | Password for `WINDOWS_CERT_PFX_B64` |
| `XRAY_WINDOWS_ZIP_SHA256` *(var)* | Pinned 64-hex SHA-256 digest for `Xray-windows-64.zip` (enforces fail-closed download verification) |
| `WINTUN_ZIP_SHA256` *(var)* | Pinned 64-hex SHA-256 digest for `wintun-<ver>.zip` (in addition to mandatory `wintun.dll` Authenticode check) |
| `HPW_RELEASE_KEY_JSON` *(discouraged)* | Only used when manually dispatching with `allow_unsafe_stateless_wots=true` — **not recommended**; prefer offline stateful signing |

</details>

---

## Contributing & Security

Contributions are very welcome — especially from **cryptographers, security auditors, and low-level Rust systems engineers**.

- **Cryptography & Security Audits:** independent review of our pure-Rust `ML-KEM-1024`, `X25519`, `Ed25519`, `WOTS+/Merkle`, `Dual-AEAD`, and `HPW-Crypt v1` implementations, constant-time analysis, side-channel resistance, and fuzzing.
- **Networking & Transport:** low-latency TUN/relay optimizations, DPI-resistant transports, Linux `nftables`/routing, and protocol interoperability.
- **Cross-Platform & UI:** Linux/macOS packaging, accessibility, and localization.

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a Pull Request, check [`CHANGELOG.md`](CHANGELOG.md) for release history, and report security issues privately per [`SECURITY.md`](SECURITY.md).

---

## Star History

<div align="center">
  <a href="https://star-history.com/#Mesokiiii/hpv-HightProtectWork&Date">
    <img src="https://api.star-history.com/svg?repos=Mesokiiii/hpv-HightProtectWork&type=Date" alt="Star History Chart" width="680" />
  </a>
</div>

---

## License

Released under the **[MIT License](LICENSE)**. If you find HPW useful, consider giving the repository a ⭐!
