//! Top-level CLI command dispatcher wired into `src/main.rs`.

use std::net::ToSocketAddrs;

use crate::app::cli::args::{help_text, parse_args, version_text, CliCommand};
use crate::app::cli::bench;
use crate::app::cli::format::{format_ping_line, format_profile_list};
use crate::app::cli::heal_cmd::{run_net_heal, run_resilience_check};
use crate::app::cli::linux_cmd::{run_nft_killswitch, run_systemd_unit};
use crate::app::cli::partner_ops::run_partner_cmd;
use crate::app::cli::release_ops::run_release_cmd;
use crate::app::cli::server_cmd::{run_export_xray, run_serve};
use crate::app::cli::sub_cmd::{run_import_sub, run_list_subs};
use crate::app::daemon::controller::DaemonController;
use crate::app::daemon::service::{default_data_dir, run_daemon_cli};
use crate::app::integration::wiring::run_full_self_test;
use crate::app::ui::dashboard::DashboardState;
use crate::app::ui::win32_window::launch_gui;
use crate::lowlevel::arch::cpuid::CpuFeatures;
use crate::net::tunnel::probe::{compute_stats, ping_batch};
use crate::routing::{RouteAction, RoutingEngine};
use crate::storage::ProfileStore;

/// Parses `std::env::args()` and executes the requested `new_hpw` command.
pub fn run_from_env() -> i32 {
    match parse_args(std::env::args().skip(1)) {
        Ok(cmd) => execute(cmd),
        Err(msg) => {
            eprintln!("error: {msg}\n{}", help_text());
            2
        }
    }
}

/// Executes a parsed `CliCommand` and returns a process exit code.
pub fn execute(cmd: CliCommand) -> i32 {
    match cmd {
        CliCommand::Help => { print!("{}", help_text()); 0 }
        CliCommand::Version => { println!("{}", version_text()); 0 }
        CliCommand::Status => {
            let cpu = CpuFeatures::detect();
            println!("{}", DashboardState::default().format_multiline());
            println!(
                "CPU ISA      : sse2={} avx2={} aesni={} pclmul={} shani={} bmi2={}",
                cpu.sse2, cpu.avx2, cpu.aesni, cpu.pclmul, cpu.shani, cpu.bmi2
            );
            0
        }
        CliCommand::BenchCrypto => { print!("{}", bench::run_and_format()); 0 }
        CliCommand::SelfTest => match run_full_self_test() {
            Ok(report) => { print!("{}", report.format_summary()); 0 }
            Err(err) => { eprintln!("SELF-TEST FAILED: {err}"); 1 }
        },
        CliCommand::Ping { targets } => run_ping(&targets),
        CliCommand::Import { uri } => run_import(&uri),
        CliCommand::ImportSub { url, user_agent, hwid } => {
            run_import_sub(&url, user_agent.as_deref(), hwid.as_deref())
        }
        CliCommand::List => run_list(),
        CliCommand::ListSubs => run_list_subs(),
        CliCommand::ExportXray { profile_id, socks_port, http_port, loglevel } => {
            run_export_xray(&profile_id, socks_port, http_port, &loglevel)
        }
        CliCommand::Serve { bind_addr, psk_hex } => run_serve(&bind_addr, psk_hex.as_deref()),
        CliCommand::RouteCheck { target } => run_route_check(&target),
        CliCommand::SystemdUnit { target } => run_systemd_unit(&target),
        CliCommand::NftKillSwitch { server_endpoint, tun_ifname, udp, no_lan, no_dhcp } => {
            run_nft_killswitch(&server_endpoint, &tun_ifname, udp, no_lan, no_dhcp)
        }
        CliCommand::NetHeal { dry_run, force } => run_net_heal(dry_run, force),
        CliCommand::ResilienceCheck => run_resilience_check(),
        CliCommand::Partner(cmd) => match run_partner_cmd(cmd) {
            Ok(out) => { print!("{out}"); 0 } Err(err) => { eprintln!("partner error: {err}"); 1 }
        },
        CliCommand::Release(cmd) => match run_release_cmd(cmd) {
            Ok(out) => { print!("{out}"); 0 } Err(err) => { eprintln!("release error: {err}"); 1 }
        },
        CliCommand::Daemon => run_daemon_cli(),
        CliCommand::Gui => match launch_gui() { Ok(()) => 0, Err(e) => { eprintln!("GUI error: {e}"); 1 } },
    }
}

fn run_ping(targets: &[String]) -> i32 {
    let mut resolved = Vec::new();
    for raw in targets {
        match raw.to_socket_addrs().ok().and_then(|mut it| it.next()) {
            Some(addr) => resolved.push((raw.as_str(), addr)),
            None => println!("{}", format_ping_line(raw, Err("resolve failed"))),
        }
    }
    if resolved.is_empty() {
        return 1;
    }
    let addrs: Vec<_> = resolved.iter().map(|(_, a)| *a).collect();
    let results = ping_batch(&addrs, 2_000, 8);
    for ((raw, _), res) in resolved.iter().zip(results.iter()) {
        let status = res.rtt_ms().ok_or("unreachable");
        println!("{}", format_ping_line(raw, status));
    }
    let stats = compute_stats(&results);
    println!("Summary: {}/{} reachable", stats.reachable, stats.total);
    if stats.reachable > 0 { 0 } else { 1 }
}

fn run_import(uri: &str) -> i32 {
    let mut ctrl = match DaemonController::open(&default_data_dir(), true) {
        Ok(c) => c,
        Err(err) => { eprintln!("import storage error: {err}"); return 1; }
    };
    let profile = match ctrl.import_uri(uri) {
        Ok(p) => p,
        Err(err) => { eprintln!("import error: {err}"); return 1; }
    };
    println!(
        "Imported OK: id={} kind={:?} name={} endpoint={}:{} security={} net={}",
        profile.id, profile.kind, profile.name, profile.host, profile.port,
        profile.security, profile.network
    );
    0
}

fn run_list() -> i32 {
    let wal = default_data_dir().join("profiles.wal");
    if !wal.exists() {
        println!("No profiles stored yet (use --import or --import-sub).");
        return 0;
    }
    let store = match ProfileStore::open(&wal) {
        Ok(s) => s,
        Err(err) => { eprintln!("list store error: {err}"); return 1; }
    };
    let list = store.list_profiles();
    print!("{}", format_profile_list(&list));
    0
}

fn run_route_check(target: &str) -> i32 {
    let mut engine = RoutingEngine::new();
    engine.add_domain_suffix("local", RouteAction::Direct);
    engine.add_domain_suffix("lan", RouteAction::Direct);
    println!("Route [{target}:443] => {:?}", engine.decide_target(target, 443, None));
    0
}
