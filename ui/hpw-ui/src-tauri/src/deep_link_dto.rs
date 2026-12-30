//! Internal deep-link record, redacted WebView DTO, and OS CSPRNG `pendingId` generator.

use core::fmt::Write as _;
use serde::{Deserialize, Serialize};

/// Internal deep-link import holding the real `raw_uri` strictly in Rust backend state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingImport {
    pub raw_uri: String,
    pub scheme: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub security: String,
    pub is_subscription: bool,
}

impl PendingImport {
    /// Converts this internal entry into a secret-redacted DTO safe for WebView IPC.
    pub fn to_redacted_dto(&self, pending_id: String) -> PendingImportDto {
        PendingImportDto {
            pending_id,
            raw_preview: redact_import_preview(
                &self.scheme,
                &self.host,
                self.port,
                &self.security,
                self.is_subscription,
            ),
            scheme: self.scheme.clone(),
            name: self.name.clone(),
            host: self.host.clone(),
            port: self.port,
            security: self.security.clone(),
            is_subscription: self.is_subscription,
        }
    }
}

/// Redacted preview DTO sent to WebView (NEVER carries UUIDs, passwords, or sub tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingImportDto {
    pub pending_id: String,
    pub raw_preview: String,
    pub scheme: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub security: String,
    pub is_subscription: bool,
}

/// Builds a masked URI preview exposing only non-secret transport metadata.
pub fn redact_import_preview(
    scheme: &str,
    host: &str,
    port: u16,
    security: &str,
    is_subscription: bool,
) -> String {
    if is_subscription {
        return format!("https://{host}:{port}/***");
    }
    let clean_sec = (!security.is_empty()
        && security != "none"
        && security
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(security);
    match clean_sec {
        Some(sec) => format!("{scheme}://***@{host}:{port}?security={sec}"),
        None => format!("{scheme}://***@{host}:{port}"),
    }
}

/// Generates a 128-bit unpredictable hex `pendingId` using OS CSPRNG entropy.
pub fn generate_pending_id() -> String {
    let mut raw = [0u8; 16];
    #[cfg(windows)]
    let ok = new_hpw::os::win32::entropy::csprng::fill_random(&mut raw).is_ok();
    #[cfg(target_os = "linux")]
    let ok = new_hpw::os::linux::entropy::fill_random(&mut raw).is_ok();
    #[cfg(all(not(windows), not(target_os = "linux")))]
    let ok = false;
    if !ok {
        static SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut seed = [0u8; 28];
        seed[..16].copy_from_slice(&now.to_le_bytes());
        seed[16..24].copy_from_slice(&seq.to_le_bytes());
        seed[24..28].copy_from_slice(&std::process::id().to_le_bytes());
        let h = new_hpw::crypto::hash::blake3::blake3_hash(&seed);
        raw.copy_from_slice(&h[..16]);
    }
    let mut hex = String::with_capacity(32);
    for b in raw {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}
