//! Zero-dependency command-line argument parser for `new_hpw`.

use super::heal_cmd::parse_net_heal_args;
use super::linux_cmd::{parse_nft_killswitch_args, parse_systemd_unit_args};
use super::partner_cmd::parse_partner_args;
pub use super::partner_cmd::PartnerCmd;
use super::release_cmd::parse_release_args;
pub use super::release_cmd::ReleaseCmd;
use super::server_cmd::parse_export_xray_args;
use super::sub_cmd::parse_import_sub_args;

/// Parsed top-level CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Print live engine status and cipher suite summary.
    Status,
    /// Run microbenchmarks for SWAR checksums, X25519, ML-KEM-1024, and Dual-AEAD.
    BenchCrypto,
    /// Execute full cross-subsystem cryptographic, network, and storage self-test.
    SelfTest,
    /// Measure TCP/UDP latency to one or more `host:port` targets.
    Ping { targets: Vec<String> },
    /// Parse, inspect, and persist a VPN share URI (`vless://`, `vmess://`, `trojan://`, `ss://`, `hpw://`).
    Import { uri: String },
    /// Fetch an HTTPS/HTTP subscription (Happ-compatible UA, opt-in HWID) and persist servers.
    ImportSub { url: String, user_agent: Option<String>, hwid: Option<String> },
    /// List all saved server profiles from `profiles.wal`.
    List,
    /// List all persisted subscriptions and their full metadata from `profiles.wal`.
    ListSubs,
    /// Print sanitized `xray.json` configuration for a stored profile ID or tag.
    ExportXray { profile_id: String, socks_port: u16, http_port: u16, loglevel: String },
    /// Run a standalone Post-Quantum Hybrid Tunnel Server (`X25519+ML-KEM-1024+Dual-AEAD`).
    Serve { bind_addr: String, psk_hex: Option<String> },
    /// Evaluate routing rules against a domain or IPv4/IPv6 target.
    RouteCheck { target: String },
    /// Print a hardened systemd unit file for `hpwd` or `server`.
    SystemdUnit { target: String },
    /// Print an atomic nftables anti-leak Kill-Switch ruleset.
    NftKillSwitch { server_endpoint: String, tun_ifname: String, udp: bool, no_lan: bool, no_dhcp: bool },
    /// Heal orphaned proxy, firewall, routes, DNS cache, and crash journal.
    NetHeal { dry_run: bool, force: bool },
    /// Run live non-destructive self-healing resilience subsystem verification.
    ResilienceCheck,
    /// Partner provisioning CLI (`keygen`, `encrypt-link`, `pack-theme`, `pack-routing`, `verify`, `build-bundle`).
    Partner(PartnerCmd),
    /// Release signing & SFX packaging CLI (`keygen`, `pack-sfx`, `sign`).
    Release(ReleaseCmd),
    Daemon,
    Gui,
    Help,
    Version,
}

/// Parses CLI arguments (excluding argv[0]) into a `CliCommand`.
pub fn parse_args<I, S>(iter: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args = iter.into_iter().map(Into::into);
    let Some(first) = args.next() else {
        return Ok(CliCommand::Help);
    };

    match first.as_str() {
        "status" | "--status" | "-s" => Ok(CliCommand::Status),
        "bench" | "--bench" | "bench-crypto" | "--bench-crypto" => Ok(CliCommand::BenchCrypto),
        "self-test" | "--self-test" | "selftest" => Ok(CliCommand::SelfTest),
        "list" | "--list" | "-l" => Ok(CliCommand::List),
        "list-subs" | "--list-subs" => Ok(CliCommand::ListSubs),
        "daemon" | "--daemon" | "-d" => Ok(CliCommand::Daemon),
        "gui" | "--gui" | "-g" => Ok(CliCommand::Gui),
        "help" | "--help" | "-h" => Ok(CliCommand::Help),
        "version" | "--version" | "-V" => Ok(CliCommand::Version),
        "ping" | "--ping" => {
            let targets: Vec<String> = args.collect();
            if targets.is_empty() {
                Err("ping requires at least one target (host:port)".to_string())
            } else {
                Ok(CliCommand::Ping { targets })
            }
        }
        "import" | "--import" => {
            let uri = args.next().ok_or_else(|| "import requires a VPN URI argument".to_string())?;
            Ok(CliCommand::Import { uri })
        }
        "import-sub" | "--import-sub" => parse_import_sub_args(&mut args),
        "export-xray" | "--export-xray" => parse_export_xray_args(&mut args),
        "serve" | "--serve" => {
            let bind_addr = args.next().ok_or_else(|| "serve requires <bind_addr> [psk_hex] (or HPW_PSK env)".to_string())?;
            let psk_hex = args.next();
            if let Some(extra) = args.next() {
                return Err(format!("unexpected extra argument '{extra}' for serve"));
            }
            Ok(CliCommand::Serve { bind_addr, psk_hex })
        }
        "route-check" | "--route-check" => {
            let target = args.next().ok_or_else(|| "route-check requires a domain or IP target".to_string())?;
            Ok(CliCommand::RouteCheck { target })
        }
        "systemd-unit" | "--systemd-unit" => parse_systemd_unit_args(&mut args),
        "nft-killswitch" | "--nft-killswitch" => parse_nft_killswitch_args(&mut args),
        "net-heal" | "--net-heal" | "recover" | "--recover" => parse_net_heal_args(&mut args),
        "resilience-check" | "--resilience-check" => Ok(CliCommand::ResilienceCheck),
        "partner" | "--partner" => parse_partner_args(&args.collect::<Vec<_>>()).map(CliCommand::Partner),
        "release" | "--release" => parse_release_args(&args.collect::<Vec<_>>()).map(CliCommand::Release),
        other => Err(format!("unknown command '{other}' (use --help for usage)")),
    }
}

/// Returns concise CLI usage documentation.
pub fn help_text() -> &'static str {
    concat!(
        "new_hpw - Post-Quantum Hardened Zero-Dependency VPN Engine\n\n",
        "USAGE:\n  new_hpw <COMMAND> [ARGS]\n\n",
        "COMMANDS:\n",
        "  --status, status                  Show cipher suite & dashboard snapshot\n",
        "  --self-test, self-test            Run end-to-end self-test across all subsystems\n",
        "  --bench, bench                    Benchmark SWAR, X25519, ML-KEM-1024, Dual-AEAD\n",
        "  --ping <host:port>...             Measure endpoint RTT latency\n",
        "  --import <uri>                    Parse & save VPN share URI to profiles.wal\n",
        "  --import-sub <url> [--ua <str>] [--hwid <str>]  Fetch subscription & save servers\n",
        "  --list, list                      List all saved profiles from profiles.wal\n",
        "  --list-subs, list-subs            List saved subscriptions & full metadata\n",
        "  --export-xray <id> [opts]       Print sanitized xray.json (--socks-port/--http-port/--loglevel)\n",
        "  --serve <bind_addr> [psk_hex]     Run PQ Server (prefer HPW_PSK env var over argv)\n",
        "  --route-check <domain|ip>         Evaluate routing decision for target\n",
        "  --systemd-unit [hpwd|server]      Print hardened systemd unit file\n",
        "  --nft-killswitch <ip:port> [...]  Print nftables KS (--tun/--udp/--no-lan/--no-dhcp)\n",
        "  --net-heal [--dry-run] [--force]  Heal orphaned proxy/firewall/routes & DNS cache\n",
        "  --resilience-check                Verify sleep detector, uplink, journal & FSM\n",
        "  partner <subcmd> [opts]           Partner toolkit (keygen/encrypt-link/pack-theme/pack-routing/verify/build-bundle)\n",
        "  release <subcmd> [opts]           Release toolkit (keygen/pack-sfx/sign)\n",
        "  --daemon, daemon                  Start daemon service & authenticated IPC\n",
        "  --gui, gui                        Launch native Win32 dark-mode GUI & tray\n",
        "  --version, -V                     Show version and cryptographic profile\n",
        "  --help, -h                        Show this help message\n",
    )
}

/// Returns single-line version & PQ suite identifier.
pub fn version_text() -> &'static str {
    concat!(
        "new_hpw ",
        env!("CARGO_PKG_VERSION"),
        " (pure-rust; X25519+ML-KEM-1024+XChaCha20Poly1305/AES-256-GCM)"
    )
}
