//! Platform dispatcher for OS-specific proxy, firewall, and route crash recovery.

use std::net::Ipv4Addr;

use super::journal::NetStateJournal;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// Restores original system proxy settings (or direct mode) cleanly across Windows and Linux.
pub(crate) fn heal_proxy(
    journal: Option<&NetStateJournal>,
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let orig = journal.filter(|j| {
        j.orig_proxy_enabled
            && !j.orig_proxy_server.is_empty()
            && !j.orig_proxy_server.contains('\0')
            && !j.orig_proxy_bypass.contains('\0')
    });
    #[cfg(windows)]
    {
        windows::heal_proxy(orig, dry_run, actions)
    }
    #[cfg(target_os = "linux")]
    {
        linux::heal_proxy(orig, dry_run, actions)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (orig, dry_run);
        actions.push("proxy: unsupported platform; skipped".to_owned());
        false
    }
}

/// Cleans stale OS kill-switch firewall state (`nftables` on Linux, BFE dynamic note on Windows).
pub(crate) fn heal_firewall(dry_run: bool, actions: &mut Vec<String>) -> bool {
    #[cfg(windows)]
    {
        windows::heal_firewall(dry_run, actions)
    }
    #[cfg(target_os = "linux")]
    {
        linux::heal_firewall(dry_run, actions)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = dry_run;
        actions.push("firewall: unsupported platform; skipped".to_owned());
        false
    }
}

/// Removes stale split-default (`0.0.0.0/1`, `128.0.0.0/1`) and optional `/32` bypass routes.
pub(crate) fn heal_routes(
    server_ip: Option<&str>,
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let bypass_v4 = server_ip
        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
        .filter(|ip| !ip.is_unspecified());
    #[cfg(windows)]
    {
        windows::heal_routes(bypass_v4, dry_run, actions)
    }
    #[cfg(target_os = "linux")]
    {
        linux::heal_routes(bypass_v4, dry_run, actions)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (bypass_v4, dry_run);
        actions.push("routes: unsupported platform; skipped".to_owned());
        false
    }
}
