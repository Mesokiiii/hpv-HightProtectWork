//! CLI handlers for `--net-heal [--dry-run]` (`--recover`) and `--resilience-check`.

use std::fmt::Write as _;

use super::args::CliCommand;
use crate::app::daemon::service::default_data_dir;
use crate::os::net::resilience::clock::{
    current_boot_epoch_secs, read_dual_clock, ClockSample, SleepDetector, DEFAULT_SLEEP_THRESHOLD_MS,
};
use crate::os::net::resilience::heal::heal_network_state;
use crate::os::net::resilience::journal::{NetStateJournal, FLAG_PROXY_MUTATED, FLAG_ROUTES_MUTATED, FLAG_WFP_ARMED};
use crate::os::net::resilience::signals::{is_shutdown_signaled, shutdown_signal_reason, ShutdownReason};

/// Parses optional `--dry-run` and `--force` flags for `--net-heal` / `--recover`.
pub fn parse_net_heal_args<I: Iterator<Item = String>>(args: &mut I) -> Result<CliCommand, String> {
    let (mut dry_run, mut force) = (false, false);
    for arg in args {
        match arg.as_str() {
            "--dry-run" | "-n" => dry_run = true,
            "--force" => force = true,
            other => return Err(format!("unknown option '{other}' for net-heal (expected --dry-run|--force)")),
        }
    }
    Ok(CliCommand::NetHeal { dry_run, force })
}

/// Executes `--net-heal [--dry-run] [--force]` (`--recover`) and prints the recovery summary.
pub fn run_net_heal(dry_run: bool, force: bool) -> i32 {
    match heal_network_state(&default_data_dir(), force, dry_run) {
        Ok(report) => { println!("{}", report.format_summary()); 0 }
        Err(err) => { eprintln!("net-heal error: {err}"); 1 }
    }
}

/// Executes `--resilience-check` and prints the live non-destructive verification report.
pub fn run_resilience_check() -> i32 {
    match render_resilience_check() {
        Ok(report) => { print!("{report}"); 0 }
        Err(err) => { eprintln!("resilience-check FAILED: {err}"); 1 }
    }
}

/// Runs fast non-destructive resilience checks (dual-clock, signals, uplink, journal, FSM).
pub fn render_resilience_check() -> Result<String, String> {
    let mut out = String::from("new_hpw Network Resilience Self-Check:\n");
    let (live, boot_epoch) = (read_dual_clock(), current_boot_epoch_secs());
    let mut det = SleepDetector::with_initial(
        ClockSample { biased_ns: 1_000_000_000, unbiased_ns: 1_000_000_000 },
        DEFAULT_SLEEP_THRESHOLD_MS,
    );
    if det.poll_sample(ClockSample { biased_ns: 1_100_000_000, unbiased_ns: 1_000_000_000 }).is_some() {
        return Err("sleep detector false-triggered on 100ms jitter".into());
    }
    let wake = det
        .poll_sample(ClockSample { biased_ns: 28_801_100_000_000, unbiased_ns: 1_000_000_000 })
        .ok_or_else(|| "sleep detector missed 8h hibernation jump".to_string())?;
    let _ = writeln!(
        out, "  [PASS] Dual-Clock Sleep Detector: biased={}ms unbiased={}ms boot_epoch={} (8h wake={}ms)",
        live.biased_ns / 1_000_000, live.unbiased_ns / 1_000_000, boot_epoch, wake.sleep_duration_ms
    );

    let reasons_ok = [(0, ShutdownReason::None), (1, ShutdownReason::Interrupt),
        (2, ShutdownReason::Terminate), (3, ShutdownReason::SystemShutdown), (4, ShutdownReason::Suspend)]
        .into_iter().all(|(v, exp)| ShutdownReason::from_u8(v) == exp);
    if !reasons_ok { return Err("signal guard ShutdownReason roundtrip mismatch".into()); }
    let _ = writeln!(
        out, "  [PASS] Signal Guard: reason={:?} signaled={} (lock-free table OK)",
        shutdown_signal_reason(), is_shutdown_signaled()
    );

    let _ = writeln!(out, "  {}", probe_os_uplink());

    let sample = NetStateJournal {
        flags: FLAG_PROXY_MUTATED | FLAG_WFP_ARMED | FLAG_ROUTES_MUTATED,
        owner_pid: std::process::id(), boot_epoch_secs: boot_epoch,
        tun_ifname: "hpw0".into(), server_ip: "203.0.113.10".into(), server_port: 443,
        orig_proxy_enabled: false, orig_proxy_server: String::new(), orig_proxy_bypass: "<local>".into(),
    };
    let mut raw = sample.encode();
    if NetStateJournal::decode(&raw).map_err(|e| format!("journal decode: {e}"))? != sample {
        return Err("journal roundtrip mismatch".into());
    }
    raw[10] ^= 0x01;
    if NetStateJournal::decode(&raw).is_ok() { return Err("journal accepted 1-bit tamper".into()); }
    let _ = writeln!(out, "  [PASS] Journal CRC32C: {}B roundtrip=OK tamper_rejected=OK", raw.len());

    verify_fsm_lifecycle()?;
    out.push_str("  [PASS] Resilience FSM: hibernation->roam->failsafe->rearm->shutdown OK\n");
    Ok(out)
}

fn verify_fsm_lifecycle() -> Result<(), String> {
    use crate::os::net::resilience::fsm::{
        NetResilienceFsm, ResilienceAction::*, ResilienceEvent::*, ResilienceState::*,
    };
    let mut fsm = NetResilienceFsm::default();
    let _ = fsm.step(0, ConnectRequested);
    let _ = fsm.step(100, ConnectedOk);
    let wake = fsm.step(28_800_100, SystemWake { sleep_ms: 28_800_000 });
    if !wake.contains(&MigrateBypassRoute) || !wake.contains(&RelaxBlockingState) {
        return Err("FSM wake actions missing bypass/relax".into());
    }
    if !fsm.step(28_800_200, NetworkChanged).is_empty() { return Err("FSM debounce failed".into()); }
    if !fsm.step(28_800_600, NetworkChanged).contains(&StartPqReconnect) { return Err("FSM roam failed".into()); }
    let fs = fsm.step(28_804_200, ProbeFailed);
    if !matches!(fsm.state(), FailSafeBypass { .. }) || !fs.contains(&RelaxBlockingState) {
        return Err("FSM FailSafeBypass transition failed".into());
    }
    if !fsm.step(28_806_000, ConnectedOk).contains(&RearmProtection) || fsm.state() != Connected {
        return Err("FSM rearm on ConnectedOk failed".into());
    }
    if !fsm.step(28_807_000, ShutdownSignal).contains(&HealAndClearJournal) || fsm.state() != ShuttingDown {
        return Err("FSM ShutdownSignal heal failed".into());
    }
    Ok(())
}

#[cfg(windows)]
fn probe_os_uplink() -> String {
    use crate::os::net::resilience::win_route::query_best_uplink_v4;
    match query_best_uplink_v4([1, 1, 1, 1]) {
        Ok(u) => format!(
            "[PASS] OS Uplink (Win32 GetBestRoute2): ifindex={} next_hop={}.{}.{}.{} metric={}",
            u.interface_index, u.next_hop_v4[0], u.next_hop_v4[1], u.next_hop_v4[2], u.next_hop_v4[3], u.metric
        ),
        Err(e) => format!("[WARN] OS Uplink (Win32 GetBestRoute2): offline/unavailable ({e})"),
    }
}

#[cfg(target_os = "linux")]
fn probe_os_uplink() -> String {
    use crate::os::net::resilience::linux_uplink::detect_physical_uplink;
    match detect_physical_uplink(None) {
        Ok(u) => format!("[PASS] OS Uplink (/proc/net/route): iface={} gw={} metric={}", u.ifname, u.gateway_addr(), u.metric),
        Err(e) => format!("[WARN] OS Uplink (/proc/net/route): offline/unavailable ({e})"),
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn probe_os_uplink() -> String { "[INFO] OS Uplink: unsupported platform".into() }
