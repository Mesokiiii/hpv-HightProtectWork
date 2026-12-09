//! Windows Filtering Platform (WFP) dynamic sessions, filter builder, and kill switch.

pub mod builder;
pub mod compile;
pub mod ffi;
pub mod filter_types;
pub mod filters;
pub mod guids;
pub mod killswitch;
pub mod session;
pub mod types;

pub use builder::WfpTransactionBuilder;
pub use filters::{WfpAction, WfpIpVersion, WfpRuleKind, WfpRuleSpec};
pub use killswitch::{KillSwitch, KillSwitchConfig};
pub use session::WfpDynamicSession;
