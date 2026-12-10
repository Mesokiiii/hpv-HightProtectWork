//! Platform dispatcher for OS-specific proxy, firewall, and multi-IP route crash recovery.

use std::net::Ipv4Addr;

use super::journal::NetStateJournal;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_routes;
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

/// Parses comma-separated IPv4 entries from a journal `server_ip` field (ignoring invalid/0.0.0.0).
pub(crate) fn parse_bypass_ipv4s(server_ip: Option<&str>) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    let Some(raw) = server_ip else {
        return ips;
    };
    for token in raw.split(',') {
        if let Ok(ip) = token.trim().parse::<Ipv4Addr>() {
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

/// Removes stale split-default (`0.0.0.0/1`, `128.0.0.0/1`) and all CSV `/32` bypass routes.
pub(crate) fn heal_routes(
    server_ip: Option<&str>,
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let bypass_v4 = parse_bypass_ipv4s(server_ip);
    #[cfg(windows)]
    {
        windows::heal_routes(&bypass_v4, dry_run, actions)
    }
    #[cfg(target_os = "linux")]
    {
        linux_routes::heal_routes(&bypass_v4, dry_run, actions)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (bypass_v4, dry_run);
        actions.push("routes: unsupported platform; skipped".to_owned());
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_csv_multi_ip_and_dry_run_heals_all_bypass_routes() {
        let ips = parse_bypass_ipv4s(Some("203.0.113.10, 198.51.100.20, 0.0.0.0, 2001:db8::1, 203.0.113.10"));
        assert_eq!(ips, vec![Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(198, 51, 100, 20)]);

        let mut actions = Vec::new();
        assert!(heal_routes(Some("203.0.113.10,198.51.100.20"), true, &mut actions));
        let joined = actions.join("\n");
        assert!(joined.contains("0.0.0.0/1") && joined.contains("128.0.0.0/1"));
        assert!(joined.contains("203.0.113.10/32") && joined.contains("198.51.100.20/32"));
        assert!(!joined.contains("0.0.0.0/0"));
    }
}
