# Security Policy

Security and cryptographic integrity are foundational goals of **HPW (`new_hpw`)**. We actively welcome independent audits and responsible vulnerability disclosures from security researchers, cryptographers, and systems engineers.

## Supported Versions

Only the latest release branch receives security fixes and signed post-quantum updates (`manifest.nhpwsig`):

| Version | Supported |
|---|---|
| `0.2.x` (latest) | :white_check_mark: Yes |
| `< 0.2.0` | :x: Please upgrade via the signed SFX installer |

## Scope of Interest

We especially encourage reviews and reports covering:

- **Pure-Rust Cryptography (`src/crypto/`, `src/protocol/partner/`):** `ML-KEM-1024`, `X25519`, `Ed25519`, `WOTS+/Merkle`, `Dual-AEAD`, `SHA3-512`, `BLAKE3`, `HPW-Crypt v1`, constant-time guarantees, and side-channel resistance.
  - **Tier A vs. Tier B (`HPW-Crypt`):** Tier A (`newhpw://crypt1/`) targets a compile-time client epoch key and therefore provides **link obfuscation + Ed25519 authenticity only** — not confidentiality against reverse engineering of the binary. Post-quantum payload confidentiality is provided by **Tier B** (`ML-KEM-1024 + X25519`).
- **Active Transport Scope:** Live client tunneling currently uses **Xray-core** (`VLESS`, `VMess`, `Trojan`, `Shadowsocks`). Client launching for `PqNative`, `WireGuard`, and `Hysteria2` is planned/not yet enabled; `new_hpw --serve` is an experimental PQ handshake/mux-echo daemon.
- **WFP Kill Switch & Leak Prevention (`src/os/net/wfp/`, `src/app/daemon/kill_switch/`):** IPv4/IPv6, DNS/DoT/DoQ, DHCP/NDP leak windows, atomic `replace_live` transactions, and `Lockdown` behavior.
- **Privilege Boundaries & IPC (`src/ipc/`, `src/bin/hpw_setup/`, `ui/hpw-ui/`):** Windows Named Pipe DACL/MIC SACL (`S:(ML;;NW;;;ME)`), UAC elevation boundaries, and `.hpwtheme` CSS/SVG sandbox isolation.
- **Post-Quantum Auto-Updater (`src/updater/`):** Manifest verification, anti-downgrade SemVer enforcement, and SFX payload integrity.

## Release Signing & Supply-Chain Hygiene

- **Offline Stateful PQ Signing:** `WOTS+/Merkle` keys are stateful one-time signature keys. Never store an immutable `HPW_RELEASE_KEY_JSON` in CI secrets; reusing a leaf index breaks post-quantum unforgeability. Sign `manifest.nhpwsig` offline using a stateful key and upload it to the release.
- **Pinned Third-Party Binaries:** Windows release packaging verifies `wintun.dll` Authenticode validity (`Get-AuthenticodeSignature` status `Valid`) and enforces SHA-256 pinning for `Xray-windows-64.zip` and `wintun-<ver>.zip` when `XRAY_WINDOWS_ZIP_SHA256` / `WINTUN_ZIP_SHA256` are configured.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues or Discussions.**

Instead, please report privately via **[GitHub Security Advisories](https://github.com/Mesokiiii/hpv-HightProtectWork/security/advisories/new)** ("Report a vulnerability" in the Security tab).

Please include:
- A clear description of the vulnerability and its potential impact.
- Affected version(s), platform (Windows/Linux), and relevant module paths.
- Minimal reproduction steps or proof-of-concept (if applicable).

We aim to acknowledge reports within **48 hours** and coordinate remediation and disclosure responsibly.
