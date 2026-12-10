//! Cross-platform TUN OS control plane: privilege checks, Wintun/TUN detection,
//! LUID/alias resolution, interface bring-up, server bypass host/IP extraction, and DNS flush.

mod hosts;
mod hosts_ip;
mod win_luid;
mod win_priv;
mod win_routes;

#[cfg(test)]
mod tests;

/// Default TUN virtual network interface alias/name.
pub const DEFAULT_TUN_NAME: &str = "hpw-tun0";

/// Default legacy/Linux local IPv4 address assigned to the TUN interface (`/30`).
pub const DEFAULT_TUN_IPV4: &str = "10.255.0.1";

/// Default IPv4 subnet mask for the `/30` TUN point-to-point link.
pub const DEFAULT_TUN_MASK: &str = "255.255.255.252";

/// Default legacy/Linux peer/gateway IPv4 address used for TUN split-default routes.
pub const DEFAULT_TUN_GW: &str = "10.255.0.2";

/// Default DNS servers configured on the TUN interface.
pub const DEFAULT_TUN_DNS: &[&str] = &["1.1.1.1", "8.8.8.8"];

/// Default interface and route metric for the TUN adapter (wins over typical LAN/Wi-Fi).
pub const DEFAULT_TUN_METRIC: u32 = 3;

pub use hosts::extract_profile_hosts;
pub use hosts_ip::{is_public_ip, is_public_ipv4, is_public_ipv6, resolve_profile_ips, resolve_profile_ipv4s};
pub use win_luid::{resolve_interface_alias, wait_for_tun_interface_luid};
pub use win_priv::{has_wintun_dll, is_process_elevated};
pub use win_routes::{
    add_bypass_routes, configure_tun_interface, install_split_default_routes,
    remove_bypass_routes, remove_split_default_routes, wait_for_tun_interface,
};
