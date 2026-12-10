//! Windows Filtering Platform (WFP) dynamic sessions, filter builder, and kill switch.

pub mod app_id;
pub mod builder;
pub mod compile;
pub mod compile_conds;
pub mod config;
pub mod errors;
pub mod ffi;
pub mod filter_types;
pub mod filters;
pub mod guids;
pub mod killswitch;
pub mod ruleset;
pub mod session;
pub mod types;

pub use app_id::{normalize_wfp_app_path, WfpAppIdBlob};
pub use builder::WfpTransactionBuilder;
pub use config::KillSwitchConfig;
pub use errors::{format_wfp_error, is_access_denied, is_bfe_unavailable, wfp_status_name};
pub use filters::{WfpAction, WfpDirection, WfpIpVersion, WfpRuleKind, WfpRuleSpec};
pub use killswitch::KillSwitch;
pub use ruleset::build_vpn_ruleset;
pub use session::WfpDynamicSession;
