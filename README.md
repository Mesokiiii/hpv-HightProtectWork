<p align="center">
  <b>English</b> |
  <a href="README.ru.md">Русский</a> |
  <a href="README.zh-CN.md">简体中文</a>
</p>

# HPW (`new_hpw`)

Zero-dependency Rust **client shell (wrapper)** for proxy/tunnel cores with an isolated Tauri v2 desktop frontend, seamless A/B outbound switching, persistent Wintun TUN gateway, and post-quantum hybrid-signed auto-updates.

> [!IMPORTANT]
> **HPW is not a VPN service.** It is a client shell only — it does not provide, sell, or bundle any servers, subscriptions, or network access. The application works exclusively with configurations supplied by the user or third-party infrastructure.

## Download

Official release binaries are published at [GitHub Releases](https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest):

| Asset | Description |
|---|---|
| `hpw-setup-win64.exe` | Windows x64 self-extracting installer (UAC Administrator elevation, automatic `newhpw://` protocol registration, Desktop & Start Menu shortcuts) |
| `hpw-win64-portable.zip` | Windows x64 portable archive (no installation required) |
| `hpw-linux-x86_64.tar.gz` | Linux x86_64 static `musl` binaries (`new_hpw`, `hpwd`) |
| `manifest.nhpwsig` | Post-Quantum hybrid-signed release manifest (`Ed25519` + `WOTS+/Merkle`) |
| `SHA256SUMS.txt` | SHA-256 checksums for all release assets |

## Architecture

- **Zero-Dependency Core Engine:** Root `Cargo.toml` has an empty `[dependencies]` table (`std` + raw OS FFI only). The Tauri v2 desktop UI (`ui/hpw-ui/src-tauri`) is isolated in its own `[workspace]` so UI crates never pollute the core engine.
- **Seamless A/B Switching & Persistent Wintun TUN Gateway:** Background daemon (`hpwd`) manages atomic A/B outbound cutovers and keeps the `wintun.dll` TUN interface and routing table stable across server switches, with self-healing crash/network recovery (`new_hpw net-heal`).
- **Supported Protocols:** VLESS (TCP / XHTTP / gRPC / WS / Reality), VMess, Trojan, Shadowsocks, and Hysteria2, alongside a native post-quantum hybrid tunnel mode (`X25519 + ML-KEM-1024 + Dual-AEAD`).
- **Post-Quantum Hybrid-Signed Auto-Updater:** Release manifests are signed with `Ed25519 + WOTS+/Merkle`, pinned to a compile-time trust anchor, verified with dual `SHA3-512 + BLAKE3` asset digests and strict anti-downgrade SemVer policy. Windows upgrades execute via a self-contained SFX runner so future architecture changes remain upgradable in place.
- **Provider Ecosystem ([`partner-kit/`](partner-kit/README.md)):** Encrypted, signed `HPW-Crypt v1` onboarding deep-links (`newhpw://crypt1/`), signed `.hpwtheme` CSS/SVG sandbox bundles, signed `.hpwroute` split-routing rulesets, and per-provider unlinkable scoped device authentication (HWID).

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

## Signing & Releases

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
  --version 0.1.0 \
  --channel stable \
  --base-url "https://github.com/Mesokiiii/hpv-HightProtectWork/releases/download/v0.1.0" \
  --asset release_out/hpw-setup-win64.exe \
  --asset release_out/hpw-win64-portable.zip \
  --asset release_out/hpw-linux-x86_64.tar.gz \
  --out release_out/manifest.nhpwsig
```

### Automated GitHub Actions Releases

Pushing a version tag (`git tag v0.1.0 && git push origin v0.1.0`) or triggering the **Release** workflow manually (`workflow_dispatch` with a `version` input) builds Windows and Linux artifacts and publishes a GitHub Release via [`.github/workflows/release.yml`](.github/workflows/release.yml).

Configure the following optional repository secrets to enable automated signing in CI:

| Secret | Purpose |
|---|---|
| `WINDOWS_CERT_PFX_B64` | Base64-encoded CA Authenticode `.pfx` certificate (enables `signtool.exe` signing of staged EXEs and the final `hpw-setup-win64.exe` installer) |
| `WINDOWS_CERT_PASSWORD` | Password for `WINDOWS_CERT_PFX_B64` |
| `HPW_RELEASE_KEY_JSON` | Hybrid `Ed25519 + WOTS+/Merkle` release signing key JSON (enables automatic `manifest.nhpwsig` generation and upload) |

## Contributing

Contributions are very welcome — especially from **cryptographers, security auditors, and low-level systems engineers**.

Areas where help is particularly valuable:
- **Cryptography & Security Audits:** independent review of the pure-Rust `ML-KEM-1024`, `X25519`, `Ed25519`, `WOTS+/Merkle`, `Dual-AEAD`, and `HPW-Crypt v1` implementations, constant-time analysis, side-channel resistance, and fuzzing.
- **Networking & Transport:** low-latency TUN/relay optimizations, DPI-resistant transports, Linux `nftables`/routing, and protocol interoperability.
- **Cross-Platform & UI:** Linux/macOS packaging, accessibility, and localization.

Feel free to open an [Issue](https://github.com/Mesokiiii/hpv-HightProtectWork/issues) or submit a Pull Request. Keep the root core crate strictly zero-dependency (`[dependencies]` empty) and modular (`<= 150` lines per `.rs` file).
