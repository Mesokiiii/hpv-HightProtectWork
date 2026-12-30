//! Linux rtnetlink crash-recovery route cleanup for IPv4/IPv6 split-default and CSV `/32` bypasses.

use std::net::Ipv4Addr;

use crate::net::tun::linux::abi::{
    NLM_F_ACK, NLM_F_REQUEST, RTA_DST, RTM_DELROUTE, RTN_UNICAST, RTPROT_BOOT, RT_SCOPE_UNIVERSE,
    RT_TABLE_MAIN,
};
use crate::net::tun::linux::apply_netlink_messages;
use crate::net::tun::linux::netlink::{build_route_v4, NetlinkBuilder};

const AF_INET6: u8 = 10;
const ESRCH: i32 = 3;

fn build_route_v6_del(seq: u32, dst: [u8; 16], prefix_len: u8) -> Vec<u8> {
    let mut b = NetlinkBuilder::new(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq, 0);
    let rt = [
        AF_INET6, prefix_len, 0, 0, RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_UNIVERSE, RTN_UNICAST,
        0, 0, 0, 0,
    ];
    b.put_bytes(&rt);
    if prefix_len > 0 {
        b.put_attr(RTA_DST, &dst);
    }
    b.finish()
}

/// Removes stale IPv4 (`0.0.0.0/1`, `128.0.0.0/1`), IPv6 (`::/1`, `8000::/1`), and `/32` bypass routes.
pub(super) fn heal_routes(
    bypass_v4: &[Ipv4Addr],
    dry_run: bool,
    actions: &mut Vec<String>,
) -> bool {
    let mut v6_hi = [0u8; 16];
    v6_hi[0] = 0x80;
    let mut jobs = vec![
        ("0.0.0.0/1".to_owned(), build_route_v4(1, [0, 0, 0, 0], 1, None, None, None, true)),
        ("128.0.0.0/1".to_owned(), build_route_v4(2, [128, 0, 0, 0], 1, None, None, None, true)),
        ("::/1".to_owned(), build_route_v6_del(3, [0u8; 16], 1)),
        ("8000::/1".to_owned(), build_route_v6_del(4, v6_hi, 1)),
    ];
    for (idx, &ip) in bypass_v4.iter().enumerate() {
        let seq = 5u32.saturating_add(idx as u32);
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
