//! Declarative Linux split-default tunnel routing plan and RAII rollback guard.

use std::io;

#[cfg(target_os = "linux")]
use super::device::if_name_to_index;
use super::netlink::{build_addr_v4, build_link_up_mtu, build_route_v4};
#[cfg(target_os = "linux")]
use super::socket::apply_netlink_best_effort;
pub use super::socket::apply_netlink_messages;

/// Declarative split-default VPN routing plan (`0.0.0.0/1` + `128.0.0.0/1` + `/32` server bypass).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxRoutePlan {
    pub tun_name: String,
    pub tun_ip: [u8; 4],
    pub tun_prefix: u8,
    pub mtu: u32,
    pub server_ip: [u8; 4],
    pub uplink_gw: Option<[u8; 4]>,
    pub uplink_ifindex: Option<u32>,
}

impl LinuxRoutePlan {
    /// Build ordered Netlink requests: link UP+MTU, TUN IP, `/32` server bypass, `/1` split-default.
    pub fn build_apply_messages(&self, tun_ifindex: u32, start_seq: u32) -> Vec<Vec<u8>> {
        let mut seq = start_seq;
        let mut msgs = Vec::with_capacity(5);
        msgs.push(build_link_up_mtu(seq, tun_ifindex, self.mtu));
        seq = seq.wrapping_add(1);
        msgs.push(build_addr_v4(seq, tun_ifindex, self.tun_ip, self.tun_prefix, false));
        seq = seq.wrapping_add(1);
        if self.uplink_gw.is_some() || self.uplink_ifindex.is_some() {
            msgs.push(build_route_v4(
                seq, self.server_ip, 32, self.uplink_gw, self.uplink_ifindex, Some(10), false,
            ));
            seq = seq.wrapping_add(1);
        }
        msgs.push(build_route_v4(seq, [0, 0, 0, 0], 1, None, Some(tun_ifindex), Some(50), false));
        seq = seq.wrapping_add(1);
        msgs.push(build_route_v4(
            seq, [128, 0, 0, 0], 1, None, Some(tun_ifindex), Some(50), false,
        ));
        msgs
    }

    /// Build reverse-order `RTM_DELROUTE` rollback messages restoring host routing cleanly.
    pub fn build_rollback_messages(&self, tun_ifindex: u32, start_seq: u32) -> Vec<Vec<u8>> {
        let mut seq = start_seq;
        let mut msgs = Vec::with_capacity(3);
        msgs.push(build_route_v4(
            seq, [128, 0, 0, 0], 1, None, Some(tun_ifindex), Some(50), true,
        ));
        seq = seq.wrapping_add(1);
        msgs.push(build_route_v4(seq, [0, 0, 0, 0], 1, None, Some(tun_ifindex), Some(50), true));
        if self.uplink_gw.is_some() || self.uplink_ifindex.is_some() {
            seq = seq.wrapping_add(1);
            msgs.push(build_route_v4(
                seq, self.server_ip, 32, self.uplink_gw, self.uplink_ifindex, Some(10), true,
            ));
        }
        msgs
    }
}

/// RAII route guard that rolls back installed tunnel routes via `rtnetlink` on `Drop`.
#[derive(Debug)]
pub struct LinuxRouteGuard {
    rollback_msgs: Vec<Vec<u8>>,
    armed: bool,
}

impl LinuxRouteGuard {
    /// Apply `plan` for `tun_ifindex` and arm automatic rollback on `Drop`.
    pub fn apply(plan: &LinuxRoutePlan, tun_ifindex: u32) -> Result<Self, io::Error> {
        let apply_msgs = plan.build_apply_messages(tun_ifindex, 1);
        let mut rollback_msgs = plan.build_rollback_messages(tun_ifindex, 100);
        let del_seq = 100u32.wrapping_add(rollback_msgs.len() as u32);
        rollback_msgs.push(build_addr_v4(del_seq, tun_ifindex, plan.tun_ip, plan.tun_prefix, true));
        if let Err(e) = apply_netlink_messages(&apply_msgs) {
            #[cfg(target_os = "linux")]
            apply_netlink_best_effort(&rollback_msgs);
            return Err(e);
        }
        Ok(Self { rollback_msgs, armed: true })
    }

    /// Resolve `plan.tun_name` via `if_nametoindex`, apply routes, and arm rollback guard.
    pub fn apply_by_name(plan: &LinuxRoutePlan) -> Result<Self, io::Error> {
        #[cfg(target_os = "linux")]
        {
            let idx = if_name_to_index(&plan.tun_name)
                .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e.to_string()))?;
            Self::apply(plan, idx)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = plan;
            Err(io::Error::new(io::ErrorKind::Unsupported, "rtnetlink requires Linux"))
        }
    }

    /// Construct a guard from prebuilt rollback messages (useful for custom cleanup or testing).
    pub fn from_rollback_messages(rollback_msgs: Vec<Vec<u8>>) -> Self {
        Self { rollback_msgs, armed: true }
    }

    /// Disarm automatic rollback on `Drop` (e.g. if ownership is transferred).
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Returns `true` if rollback will execute on `Drop`.
    pub fn is_armed(&self) -> bool {
        self.armed
    }

    /// Inspect the serialized `RTM_DELROUTE` rollback messages held by this guard.
    pub fn rollback_messages(&self) -> &[Vec<u8>] {
        &self.rollback_msgs
    }
}

impl Drop for LinuxRouteGuard {
    fn drop(&mut self) {
        if self.armed && !self.rollback_msgs.is_empty() {
            #[cfg(target_os = "linux")]
            apply_netlink_best_effort(&self.rollback_msgs);
        }
    }
}
