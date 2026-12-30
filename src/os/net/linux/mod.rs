//! Linux OS networking & daemon integrations: atomic `nftables` kill-switch,
//! hardened `systemd` unit generation, pure-Rust `sd_notify`, and desktop/env proxy guard.

pub mod nftables;
mod nftables_exec;
pub mod proxy;
mod proxy_exec;
pub mod sd_notify;
pub mod systemd;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_proxy_sd;

pub use nftables::{
    render_nft_apply_script, render_nft_rollback_script, NftKillSwitch, NftKillSwitchConfig,
    NFT_TABLE_NAME,
};
pub use proxy::{gsettings_reset_command, LinuxProxyGuard, LinuxProxyPlan};
pub use sd_notify::{
    format_sd_status, sd_notify, sd_notify_ready, sd_notify_status, sd_notify_stopping,
    sd_notify_watchdog,
};
pub use systemd::{render_hpwd_unit, render_pq_server_unit, SystemdUnitConfig};
