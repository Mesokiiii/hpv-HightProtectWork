//! Linux rtnetlink crash-recovery route cleanup for split-default and CSV `/32` bypasses.

use std::net::Ipv4Addr;

use crate::net::tun::linux::apply_netlink_messages;
use crate::net::tun::linux::netlink::build_route_v4;

const ESRCH: i32 = 3;

/// Removes stale split-default (`0.0.0.0/1`, `128.0.0.0/1`) and all `/32` bypass routes via rtnetlink.
pub(super) fn heal_routes(
    bypass_v4: &[Ipv4Addr],
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let mut jobs = vec![
        ("0.0.0.0/1".to_owned(), build_route_v4(1, [0, 0, 0, 0], 1, None, None, None, true)),
        ("128.0.0.0/1".to_owned(), build_route_v4(2, [128, 0, 0, 0], 1, None, None, None, true)),
    ];
    for (idx, &ip) in bypass_v4.iter().enumerate() {
        let seq = 3u32.saturating_add(idx as u32);
        jobs.push((format!("{ip}/32"), build_route_v4(seq, ip.octets(), 32, None, None, None, true)));
    }
    if dry_run {
        for (label, _) in &jobs {
            actions.push(format!("dry-run: rtnetlink RTM_DELROUTE {label}"));
        }
        return true;
    }
    let mut ok = true;
    for (label, msg) in &jobs {
        match apply_netlink_messages(core::slice::from_ref(msg)) {
            Ok(()) => actions.push(format!("linux route: deleted {label}")),
            Err(e) if e.raw_os_error() == Some(ESRCH) => {
                actions.push(format!("linux route: {label} already absent (ESRCH)"));
            }
            Err(e) => {
                actions.push(format!("warn: linux route {label} failed: {e}"));
                ok = false;
            }
        }
    }
    ok
}
