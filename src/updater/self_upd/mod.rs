//! Staged self-update planning, PE/WinVerifyTrust Authenticode checks, and `.prev` rollback.

pub mod apply;
pub mod authenticode;
pub mod rollback;

pub use apply::{UpdatePlan, UpdateStep};
pub use authenticode::{
    inspect_pe_authenticode, verify_file_authenticode, AuthenticodePolicy, PeAuthenticodeInfo,
};
pub use rollback::{
    backup_path_for, cleanup_backup, rollback_if_unhealthy, rollback_previous, RollbackOutcome,
};
