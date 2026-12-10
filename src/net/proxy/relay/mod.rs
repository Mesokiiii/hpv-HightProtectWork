//! Lock-free dual-port local loopback TCP proxy relay for A/B upstream switching.

mod gateway;
mod pump;
mod sock_opts;
mod state;

#[cfg(test)]
mod tests;

pub use gateway::LocalProxyRelay;
pub use state::{RelayPorts, RelayStats};
