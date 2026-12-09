//! Authenticode policy, pure-Rust PE certificate parsing, and Windows `WinVerifyTrust`.

pub mod pe;
pub mod wintrust;

pub use pe::{inspect_pe_authenticode, PeAuthenticodeInfo};
pub use wintrust::verify_file_authenticode;

/// Authenticode verification enforcement policy for self-update staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticodePolicy {
    /// Inspect PE metadata only; rely on mandatory PQ Hybrid + dual-hash verification.
    Optional,
    /// Require a valid PE binary with an in-bounds `IMAGE_DIRECTORY_ENTRY_SECURITY` table.
    RequirePeCertificate,
    /// Require both PE certificate table AND Windows OS `WinVerifyTrust` approval.
    RequireOsTrusted,
}
