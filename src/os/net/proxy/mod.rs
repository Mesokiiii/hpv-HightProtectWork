//! WinINet per-connection system proxy guard and crash-safe snapshot/restore planner.

pub mod guard;
pub mod restore;
mod validate;
pub mod wininet_ffi;
pub(crate) mod wininet_ops;

pub use guard::ProxyGuard;
pub use restore::{ProxyMode, ProxyPlan, ProxySnapshot, DEFAULT_BYPASS_LIST};
