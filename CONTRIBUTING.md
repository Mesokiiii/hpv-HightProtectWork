# Contributing to HPW (`new_hpw`)

Thank you for your interest in contributing to **HPW**! Contributions are warmly welcomed — especially from **cryptographers, security auditors, networking engineers, and low-level Rust developers**.

## Architectural Invariants (Must Pass CI)

Before opening a Pull Request, please keep these strict project rules in mind:

1. **Zero External Dependencies in the Core Crate:** The root `Cargo.toml` MUST keep `[dependencies]` completely empty (`std` + raw OS FFI only). The Tauri v2 frontend (`ui/hpw-ui/src-tauri`) lives in its own isolated `[workspace]`.
2. **Modular 150-Line Limit (CI Enforced):** Every `.rs` source file in `src/` and `ui/hpw-ui/src-tauri/src/` MUST stay **<= 150 lines** (enforced as a hard failure in CI). Decompose complex logic into cohesive submodules (`mod.rs` + focused sibling files).
3. **Zero Compiler Warnings:** All code must compile cleanly under `RUSTFLAGS="-D warnings"`.
4. **Full Unit Test Suite Passing:** Run `cargo test --lib` (and `cargo test --manifest-path ui/hpw-ui/src-tauri/Cargo.toml` plus `clippy` on Windows) before submitting.
5. **Client Shell Positioning:** HPW is strictly a client shell — do not bundle servers, hardcoded subscriptions, or proprietary credentials.
6. **Accurate Security & Signing Claims:** Note that Tier A (`crypt1`) provides obfuscation + Ed25519 authenticity only (Tier B provides PQ encryption), active client transport is Xray-core (`VLESS`/`VMess`/`Trojan`/`SS`; `PqNative`/`WireGuard`/`Hysteria2` launch is planned), `--serve` is an experimental PQ handshake/echo daemon, and `WOTS+` release signing must be done offline (never from an immutable CI secret).

## Local Development Workflow

```bash
# 1. Fork and clone the repository
git clone https://github.com/<your-username>/hpv-HightProtectWork.git
cd hpv-HightProtectWork

# 2. Run the zero-dependency core test suite
cargo test --lib

# 3. Verify zero compiler warnings
RUSTFLAGS="-D warnings" cargo check --all-targets

# 4. Build core release binaries
cargo build --release --bins

# 5. (Windows) Build isolated Tauri v2 desktop UI
cargo build --release --manifest-path ui/hpw-ui/src-tauri/Cargo.toml
```

## High-Impact Areas for Contributions

- **Cryptography & Security Audits:** independent review of pure-Rust `ML-KEM-1024`, `X25519`, `Ed25519`, `WOTS+/Merkle`, `Dual-AEAD`, and `HPW-Crypt v1`, constant-time verification, and fuzzing harnesses.
- **Networking & Transport:** low-latency TUN/relay tuning, DPI-resistant transports, Linux `nftables`/routing parity, and protocol interoperability.
- **Cross-Platform & UX:** Linux desktop & macOS packaging, accessibility, and additional UI/docs translations.

## Pull Request Guidelines

- Keep PRs focused on a single bug fix, feature, or refactor.
- Add unit tests for new cryptographic, routing, IPC, or Kill Switch behavior.
- Fill out the PR template and link any related Issue or Discussion.

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
