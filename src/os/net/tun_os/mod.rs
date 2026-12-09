//! Cross-platform TUN OS control plane: privilege checks, Wintun/TUN detection,
//! interface bring-up, split-default routing (`0.0.0.0/1` + `128.0.0.0/1`),
//! server bypass host extraction, and DNS cache flushing.

mod hosts;
mod win_priv;
mod win_routes;

#[cfg(test)]
mod tests;

/// Default TUN virtual network interface alias/name.
pub const DEFAULT_TUN_NAME: &str = "hpw-tun0";

/// Default local IPv4 address assigned to the TUN interface (`/30`).
pub const DEFAULT_TUN_IPV4: &str = "10.255.0.1";

/// Default IPv4 subnet mask for the `/30` TUN point-to-point link.
pub const DEFAULT_TUN_MASK: &str = "255.255.255.252";

/// Default peer/gateway IPv4 address used for TUN split-default routes.
pub const DEFAULT_TUN_GW: &str = "10.255.0.2";

/// Default DNS servers configured on the TUN interface.
pub const DEFAULT_TUN_DNS: &[&str] = &["1.1.1.1", "8.8.8.8"];

/// Default interface and route metric for the TUN adapter (wins over typical LAN/Wi-Fi).
pub const DEFAULT_TUN_METRIC: u32 = 3;

pub use hosts::{extract_profile_hosts, resolve_profile_ipv4s};
pub use win_priv::{has_wintun_dll, is_process_elevated};
pub use win_routes::{
    add_bypass_routes, configure_tun_interface, install_split_default_routes,
    remove_bypass_routes, remove_split_default_routes, wait_for_tun_interface,
};
