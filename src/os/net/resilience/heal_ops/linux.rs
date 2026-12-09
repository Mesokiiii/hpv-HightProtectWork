//! Linux OS crash-recovery executors (GNOME gsettings proxy, nftables rollback, rtnetlink routes).

use std::io::{ErrorKind, Write};
use std::net::Ipv4Addr;
use std::process::{Command, ExitStatus, Stdio};

use super::super::journal::NetStateJournal;
use crate::net::tun::linux::apply_netlink_messages;
use crate::net::tun::linux::netlink::build_route_v4;
use crate::os::net::linux::{gsettings_reset_command, render_nft_rollback_script, LinuxProxyPlan};

const ESRCH: i32 = 3;

/// Restores GNOME desktop proxy settings or resets `mode` to `none` (gracefully skipping headless).
pub(super) fn heal_proxy(
    orig: Option<&NetStateJournal>,
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let (cmds, desc) = build_proxy_plan(orig);
    if dry_run {
        actions.push(format!("dry-run: {desc}"));
        return true;
    }
    for argv in &cmds {
        let Some((prog, args)) = argv.split_first() else { continue };
        let res = Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match res {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                actions.push(format!("warn: {desc} failed: {}", fmt_stderr(&out.stderr, out.status)));
                return false;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                actions.push("linux proxy: gsettings not installed (headless); clean".to_owned());
                return true;
            }
            Err(e) => {
                actions.push(format!("warn: gsettings spawn failed: {e}"));
                return false;
            }
        }
    }
    actions.push(desc);
    true
}

fn build_proxy_plan(orig: Option<&NetStateJournal>) -> (Vec<Vec<String>>, String) {
    if let Some(j) = orig {
        let plan = LinuxProxyPlan {
            http_proxy: Some(j.orig_proxy_server.clone()),
            https_proxy: Some(j.orig_proxy_server.clone()),
            socks_proxy: None,
            no_proxy: j.orig_proxy_bypass.clone(),
        };
        if plan.validate().is_ok() {
            return (plan.gsettings_commands(), format!("restore Linux gsettings proxy -> {}", j.orig_proxy_server));
        }
    }
    (vec![gsettings_reset_command()], "reset Linux gsettings proxy -> none".to_owned())
}

/// Atomically deletes `table inet new_hpw_ks` via `nft -f -`.
pub(super) fn heal_firewall(dry_run: bool, actions: &mut Vec<String>) -> bool {
    if dry_run {
        actions.push("dry-run: nftables atomic rollback (delete table inet new_hpw_ks)".to_owned());
        return true;
    }
    let mut child = match Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            actions.push("linux firewall: nft binary not found; skipped".to_owned());
            return false;
        }
        Err(e) => {
            actions.push(format!("warn: nft spawn failed: {e}"));
            return false;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(render_nft_rollback_script().as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() => {
            actions.push("linux firewall: deleted nftables table inet new_hpw_ks".to_owned());
            true
        }
        Ok(out) => {
            actions.push(format!("warn: nftables rollback failed: {}", fmt_stderr(&out.stderr, out.status)));
            false
        }
        Err(e) => {
            actions.push(format!("warn: nft wait failed: {e}"));
            false
        }
    }
}

/// Removes stale split-default (`0.0.0.0/1`, `128.0.0.0/1`) and optional `/32` bypass via rtnetlink.
pub(super) fn heal_routes(
    bypass_v4: Option<Ipv4Addr>,
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let mut jobs = vec![
        ("0.0.0.0/1".to_owned(), build_route_v4(1, [0, 0, 0, 0], 1, None, None, None, true)),
        ("128.0.0.0/1".to_owned(), build_route_v4(2, [128, 0, 0, 0], 1, None, None, None, true)),
    ];
    if let Some(ip) = bypass_v4 {
        jobs.push((format!("{ip}/32"), build_route_v4(3, ip.octets(), 32, None, None, None, true)));
    }
    if dry_run {
        for (label, _) in &jobs { actions.push(format!("dry-run: rtnetlink RTM_DELROUTE {label}")); }
        return true;
    }
    let mut ok = true;
    for (label, msg) in &jobs {
        match apply_netlink_messages(core::slice::from_ref(msg)) {
            Ok(()) => actions.push(format!("linux route: deleted {label}")),
            Err(e) if e.raw_os_error() == Some(ESRCH) => {
                actions.push(format!("linux route: {label} already absent (ESRCH)"));
            }
            Err(e) => { actions.push(format!("warn: linux route {label} failed: {e}")); ok = false; }
        }
    }
    ok
}

fn fmt_stderr(stderr: &[u8], status: ExitStatus) -> String {
    let msg = String::from_utf8_lossy(stderr).trim().to_owned();
    if msg.is_empty() { status.to_string() } else { msg }
}
