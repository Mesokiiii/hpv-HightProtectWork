//! Windows OS crash-recovery executors (WinINet proxy restore, WFP BFE note, split route cleanup).

use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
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

/// Removes stale IPv4 split-default (`0.0.0.0/1`, `128.0.0.0/1`) and optional `/32` bypass routes.
pub(super) fn heal_routes(
    bypass_v4: Option<Ipv4Addr>,
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let ip_owned = bypass_v4.map(|ip| ip.to_string());
    let mut specs: Vec<(String, [&str; 4])> = vec![
        ("0.0.0.0/1".to_owned(), ["delete", "0.0.0.0", "mask", "128.0.0.0"]),
        ("128.0.0.0/1".to_owned(), ["delete", "128.0.0.0", "mask", "128.0.0.0"]),
    ];
    if let Some(ref ip_str) = ip_owned {
        specs.push((
            format!("{ip_str}/32"),
            ["delete", ip_str.as_str(), "mask", "255.255.255.255"],
        ));
    }
    if dry_run {
        for (label, _) in &specs {
            actions.push(format!("dry-run: windows route delete {label}"));
        }
        return true;
    }
    let mut ok = true;
    for (label, args) in &specs {
        let res = Command::new("route.exe")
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
