//! Windows OS crash-recovery executors (WinINet proxy restore, WFP BFE note, route cleanup).

use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use super::super::journal::NetStateJournal;
use crate::os::net::proxy::wininet_ops::apply_plan_live;
use crate::os::net::proxy::{ProxyPlan, ProxySnapshot};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Restores WinINet per-connection proxy settings to the recorded snapshot or direct mode.
pub(super) fn heal_proxy(
    orig: Option<&NetStateJournal>,
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let (plan, desc) = match orig {
        Some(j) => {
            let snap = ProxySnapshot::http_proxy(&j.orig_proxy_server, &j.orig_proxy_bypass);
            let msg = format!("restore WinINet proxy -> {}", j.orig_proxy_server);
            (ProxyPlan::for_restore(&snap), msg)
        }
        None => (ProxyPlan::for_direct(), "reset WinINet proxy -> direct".to_owned()),
    };
    if dry_run {
        actions.push(format!("dry-run: {desc}"));
        return true;
    }
    match apply_plan_live(&plan) {
        Ok(()) => {
            actions.push(desc);
            true
        }
        Err(e) => {
            actions.push(format!("warn: {desc} failed: {e}"));
            false
        }
    }
}

/// Records that BFE dynamic WFP sessions automatically reclaim filters when a daemon exits.
pub(super) fn heal_firewall(dry_run: bool, actions: &mut Vec<String>) -> bool {
    let msg = if dry_run {
        "dry-run: windows WFP dynamic session filters auto-reclaimed by BFE"
    } else {
        "windows WFP: BFE dynamic session filters auto-reclaimed on process exit"
    };
    actions.push(msg.to_owned());
    true
}

/// Removes stale legacy IPv4 split-default (`0.0.0.0/1`, `128.0.0.0/1`) and all `/32` bypass
/// routes using the explicit `System32\route.exe` path. Never deletes global `0.0.0.0/0`.
pub(super) fn heal_routes(
    bypass_v4: &[Ipv4Addr],
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let mut specs: Vec<(String, Vec<String>)> = vec![
        ("0.0.0.0/1".into(), vec!["delete".into(), "0.0.0.0".into(), "mask".into(), "128.0.0.0".into()]),
        ("128.0.0.0/1".into(), vec!["delete".into(), "128.0.0.0".into(), "mask".into(), "128.0.0.0".into()]),
    ];
    for &ip in bypass_v4 {
        let ip_s = ip.to_string();
        specs.push((
            format!("{ip_s}/32"),
            vec!["delete".into(), ip_s, "mask".into(), "255.255.255.255".into()],
        ));
    }
    if dry_run {
        for (label, _) in &specs {
            actions.push(format!("dry-run: windows route delete {label}"));
        }
        return true;
    }
    let route_exe = sys32_route_exe();
    let mut ok = true;
    for (label, args) in &specs {
        let res = Command::new(&route_exe)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match res {
            Ok(st) if st.success() => actions.push(format!("windows route: deleted {label}")),
            Ok(_) => actions.push(format!("windows route: {label} already absent")),
            Err(e) => {
                actions.push(format!("warn: route.exe {label} failed: {e}"));
                ok = false;
            }
        }
    }
    ok
}

fn sys32_route_exe() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
    PathBuf::from(root).join("System32").join("route.exe")
}
