//! Daemon Kill Switch state machine (`Off | Standby | Armed | Lockdown`) and lifecycle glue.

mod lockdown;
mod ops;
pub(super) mod state;

pub(super) use state::DaemonKillSwitch;
#[cfg(test)]
pub(super) use state::KillSwitchMode;
