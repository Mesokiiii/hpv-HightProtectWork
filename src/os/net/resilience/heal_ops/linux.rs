//! Linux OS crash-recovery executors (GNOME gsettings proxy & nftables rollback).

use std::io::{ErrorKind, Write};
use std::process::{Command, ExitStatus, Stdio};

use super::super::journal::NetStateJournal;
use crate::os::net::linux::{gsettings_reset_command, render_nft_rollback_script, LinuxProxyPlan};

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
            return (
                plan.gsettings_commands(),
                format!("restore Linux gsettings proxy -> {}", j.orig_proxy_server),
            );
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

fn fmt_stderr(stderr: &[u8], status: ExitStatus) -> String {
    let msg = String::from_utf8_lossy(stderr).trim().to_owned();
    if msg.is_empty() { status.to_string() } else { msg }
}
