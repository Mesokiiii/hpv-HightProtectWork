//! OS network resilience: dual-clock sleep detection, signal guards, crash journal,
//! self-healing recovery, native Windows/Linux network monitors, and zero-brick FSM.

pub mod clock;
pub mod dns_flush;
pub mod fsm;
pub mod heal;
mod heal_ops;
pub mod journal;
mod journal_io;
pub mod linux_events;
pub mod linux_uplink;
mod pid_probe;
pub mod signals;
mod signals_platform;
pub mod win_events;
pub mod win_route;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_journal;

pub use clock::{
    current_boot_epoch_secs, read_dual_clock, ClockSample, SleepDetector, WakeEvent,
    DEFAULT_SLEEP_THRESHOLD_MS,
};
pub use dns_flush::{flush_os_dns_cache, DnsFlushStatus};
pub use fsm::{
    FailPolicy, NetResilienceFsm, ResilienceAction, ResilienceConfig, ResilienceEvent,
    ResilienceState,
};
pub use heal::{heal_network_state, HealReport};
pub use journal::{
    is_pid_alive, journal_path, NetStateJournal, FLAG_NFT_ARMED, FLAG_PROXY_MUTATED,
    FLAG_ROUTES_MUTATED, FLAG_TUN_ACTIVE, FLAG_WFP_ARMED, JOURNAL_FILE_NAME,
};
pub use linux_events::{
    classify_netlink_batch, LinuxNetlinkMonitor, DEFAULT_RTM_GROUPS, LINUX_EVT_ADDR,
    LINUX_EVT_LINK, LINUX_EVT_ROUTE, RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_IFADDR,
    RTMGRP_IPV6_ROUTE, RTMGRP_LINK,
};
pub use linux_uplink::{
    detect_physical_uplink, parse_proc_net_route, LinuxUplink, RTF_GATEWAY, RTF_UP,
};
pub use signals::{
    install_signal_handlers, is_shutdown_signaled, reset_shutdown_signal_for_test,
    shutdown_signal_reason, trigger_shutdown_reason, ShutdownReason,
};
pub use win_events::{
    map_power_event, DeviceNotifySubscribeParameters, WinEventFlags, WinResilienceMonitor,
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
    WIN_EVT_IFACE_CHANGE, WIN_EVT_RESUME, WIN_EVT_ROUTE_CHANGE, WIN_EVT_SUSPEND,
};
pub use win_route::{
    decode_sockaddr_inet_v4, encode_sockaddr_inet_v4, query_best_uplink_v4, IpAddressPrefix,
    MibIpForwardRow2, SockAddrInet, WinUplinkRoute,
};
