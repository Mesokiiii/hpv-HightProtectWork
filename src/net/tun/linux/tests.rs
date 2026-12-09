//! ABI layout, `validate_ifname`, golden-byte Netlink, ACK, and route-plan tests.

use core::mem::size_of;

use super::abi::*;
use super::device::LinuxTunConfig;
use super::netlink::*;
use super::route::{LinuxRouteGuard, LinuxRoutePlan};

fn ne_u16(b: &[u8], o: usize) -> u16 { u16::from_ne_bytes(b[o..o + 2].try_into().unwrap()) }
fn ne_u32(b: &[u8], o: usize) -> u32 { u32::from_ne_bytes(b[o..o + 4].try_into().unwrap()) }

fn make_ack(nl_type: u16, seq: u32, err_code: i32) -> Vec<u8> {
    let mut b = NetlinkBuilder::new(nl_type, 0, seq, 0);
    b.put_bytes(&err_code.to_ne_bytes()).put_bytes(&[0u8; 16]);
    b.finish()
}

#[test]
fn abi_struct_sizes_and_ioctls() {
    assert_eq!(size_of::<IfReqFlags>(), 40);
    assert_eq!(size_of::<NlMsgHdr>(), 16);
    assert_eq!(size_of::<IfInfoMsg>(), 16);
    assert_eq!(size_of::<IfAddrMsg>(), 8);
    assert_eq!(size_of::<RtMsg>(), 12);
    assert_eq!(size_of::<NlAttr>(), 4);
    assert_eq!(size_of::<SockAddrNl>(), 12);
    assert_eq!((TUNSETIFF, TUNSETPERSIST), (0x4004_54CA, 0x4004_54CB));
    let def = LinuxTunConfig::default();
    assert_eq!((def.name.as_str(), def.mtu, def.nonblocking), ("hpw0", 1420, true));
}

#[test]
fn validate_ifname_edge_cases() {
    assert_eq!(&validate_ifname("hpw0").unwrap()[..5], b"hpw0\0");
    assert_eq!(validate_ifname("tun-0123456789_").unwrap()[15], 0);
    assert!(validate_ifname("a").is_ok());
    for bad in ["", "0123456789abcdef", "hpw\0", "hpw/0", "hpw 0", "hpw.0", "hpwé"] {
        assert!(validate_ifname(bad).is_err(), "expected err for {bad:?}");
    }
}

#[test]
fn golden_link_up_mtu_and_attr_padding() {
    let m = build_link_up_mtu(7, 5, 1420);
    assert_eq!(m.len(), 40);
    assert_eq!((ne_u32(&m, 0), ne_u16(&m, 4), ne_u16(&m, 6), ne_u32(&m, 8)), (40, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 7));
    assert_eq!((ne_u32(&m, 20), ne_u32(&m, 24), ne_u32(&m, 28)), (5, IFF_UP, IFF_UP));
    assert_eq!((ne_u16(&m, 32), ne_u16(&m, 34), ne_u32(&m, 36)), (8, IFLA_MTU, 1420));

    let mut b = NetlinkBuilder::new(RTM_NEWLINK, NLM_F_REQUEST, 1, 0);
    b.put_attr(3, b"hpw0\0");
    let padded = b.finish();
    assert_eq!((padded.len(), ne_u16(&padded, 16)), (28, 9));
    assert_eq!(&padded[25..28], &[0, 0, 0]);
}

#[test]
fn golden_addr_v4_add_and_delete() {
    let add = build_addr_v4(9, 5, [10, 8, 0, 2], 24, false);
    assert_eq!(add.len(), 40);
    assert_eq!(ne_u16(&add, 4), RTM_NEWADDR);
    assert_eq!(ne_u16(&add, 6), NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE);
    assert_eq!((add[16], add[17], ne_u32(&add, 20)), (AF_INET, 24, 5));
    assert_eq!((ne_u16(&add, 26), &add[28..32]), (IFA_LOCAL, &[10, 8, 0, 2][..]));
    assert_eq!((ne_u16(&add, 34), &add[36..40]), (IFA_ADDRESS, &[10, 8, 0, 2][..]));

    let del = build_addr_v4(10, 5, [10, 8, 0, 2], 24, true);
    assert_eq!((del.len(), ne_u16(&del, 4), ne_u16(&del, 6)), (40, RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK));
}

#[test]
fn golden_route_v4_variants() {
    let r = build_route_v4(11, [203, 0, 113, 9], 32, Some([192, 168, 1, 1]), Some(2), Some(10), false);
    assert_eq!((r.len(), ne_u16(&r, 4)), (60, RTM_NEWROUTE));
    assert_eq!((r[16], r[17], r[20], r[21], r[23]), (AF_INET, 32, RT_TABLE_MAIN, RTPROT_BOOT, RTN_UNICAST));
    assert_eq!((ne_u16(&r, 30), &r[32..36]), (RTA_DST, &[203, 0, 113, 9][..]));
    assert_eq!((ne_u16(&r, 38), &r[40..44]), (RTA_GATEWAY, &[192, 168, 1, 1][..]));
    assert_eq!((ne_u16(&r, 46), ne_u32(&r, 48)), (RTA_OIF, 2));
    assert_eq!((ne_u16(&r, 54), ne_u32(&r, 56)), (RTA_PRIORITY, 10));

    let del = build_route_v4(12, [0, 0, 0, 0], 1, None, Some(5), Some(50), true);
    assert_eq!((del.len(), ne_u16(&del, 4)), (52, RTM_DELROUTE));
    let def0 = build_route_v4(13, [0, 0, 0, 0], 0, None, Some(5), None, false);
    assert_eq!((def0.len(), ne_u16(&def0, 30)), (36, RTA_OIF));
}

#[test]
fn parse_nlmsg_ack_ok_and_errors() {
    assert_eq!(parse_nlmsg_ack(&make_ack(NLMSG_ERROR, 42, 0), 42), Ok(()));
    assert_eq!(parse_nlmsg_ack(&make_ack(NLMSG_ERROR, 42, -EEXIST), 42), Err(EEXIST));
    assert_eq!(parse_nlmsg_ack(&make_ack(NLMSG_ERROR, 42, -EPERM), 42), Err(EPERM));
    assert_eq!(parse_nlmsg_ack(&make_ack(NLMSG_ERROR, 99, 0), 42), Err(EINVAL));
    assert_eq!(parse_nlmsg_ack(&make_ack(RTM_NEWROUTE, 42, 0), 42), Err(EINVAL));
    assert_eq!(parse_nlmsg_ack(&[0u8; 12], 42), Err(EINVAL));
}

#[test]
fn route_plan_messages_and_guard() {
    let mut plan = LinuxRoutePlan {
        tun_name: String::from("hpw0"),
        tun_ip: [10, 8, 0, 2],
        tun_prefix: 24,
        mtu: 1420,
        server_ip: [198, 51, 100, 7],
        uplink_gw: Some([192, 168, 1, 1]),
        uplink_ifindex: Some(2),
    };
    let apply = plan.build_apply_messages(7, 1);
    assert_eq!(apply.len(), 5);
    assert_eq!((ne_u16(&apply[0], 4), ne_u16(&apply[1], 4), ne_u16(&apply[2], 4)), (RTM_NEWLINK, RTM_NEWADDR, RTM_NEWROUTE));
    assert_eq!((&apply[2][32..36], &apply[3][32..36], &apply[4][32..36]), (&[198, 51, 100, 7][..], &[0, 0, 0, 0][..], &[128, 0, 0, 0][..]));

    let rollback = plan.build_rollback_messages(7, 100);
    assert_eq!(rollback.len(), 3);
    assert!(rollback.iter().all(|m| ne_u16(m, 4) == RTM_DELROUTE));
    assert_eq!((&rollback[0][32..36], &rollback[1][32..36], &rollback[2][32..36]), (&[128, 0, 0, 0][..], &[0, 0, 0, 0][..], &[198, 51, 100, 7][..]));

    let mut guard = LinuxRouteGuard::from_rollback_messages(rollback);
    assert!(guard.is_armed() && guard.rollback_messages().len() == 3);
    guard.disarm();
    assert!(!guard.is_armed());

    plan.uplink_gw = None;
    plan.uplink_ifindex = None;
    assert_eq!((plan.build_apply_messages(7, 1).len(), plan.build_rollback_messages(7, 10).len()), (4, 2));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn non_linux_stubs_fail_cleanly() {
    use super::device::LinuxTun;
    use super::route::apply_netlink_messages;
    use crate::net::tun::TunError;

    assert_eq!(LinuxTun::open(&LinuxTunConfig::default()).unwrap_err(), TunError::DllNotFound);
    assert_eq!(apply_netlink_messages(&[]).unwrap_err().kind(), std::io::ErrorKind::Unsupported);
}
