//! Bounded HTTPS manifest and asset fetcher (WinHTTP on Windows, hardened curl on Unix).

use crate::updater::error::UpdateError;
use crate::updater::pipeline::state::UpdateTrustAnchor;
use crate::updater::pipeline::url_guard::validate_https_url;

/// Hard cap for downloaded signed release manifests (256 KiB).
pub const MAX_SIGNED_MANIFEST_BYTES: usize = 256 * 1024;
/// Hard cap for downloaded release binary/installer assets (128 MiB).
pub const MAX_ASSET_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
/// Hard cap for HTTP response header blocks (32 KiB), distinct from body `SizeMismatch`.
pub(crate) const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Network timeout for manifest fetches in milliseconds (10 seconds).
pub const FETCH_TIMEOUT_MS: i32 = 10_000;
/// Network timeout for release asset fetches in milliseconds (120 seconds).
pub const ASSET_FETCH_TIMEOUT_MS: i32 = 120_000;
/// Maximum validated HTTPS redirect hops permitted per request.
pub(crate) const MAX_REDIRECTS: usize = 5;
pub(crate) const FETCH_USER_AGENT: &str = "new_hpw-updater/0.1";
#[cfg(windows)]
pub(crate) const MIN_REDIR_BODY_BYTES: usize = 16 * 1024;

#[cfg(windows)]
#[path = "fetch_win.rs"]
mod fetch_win;

/// Fetches raw signed manifest bytes over HTTPS from an allowlisted host, capped at 256 KiB.
pub(crate) fn fetch_signed_manifest_bytes(
    url: &str,
    trust: &UpdateTrustAnchor,
) -> Result<Vec<u8>, UpdateError> {
    fetch_bounded(url, MAX_SIGNED_MANIFEST_BYTES, FETCH_TIMEOUT_MS, trust).map_err(|err| match err {
        UpdateError::SizeMismatch { .. } => {
            UpdateError::InvalidManifest("fetched manifest exceeds 256 KiB cap")
        }
        other => other,
    })
}

/// Fetches a release asset over HTTPS with validated redirects, 120s timeout, and exact size check.
pub(crate) fn fetch_verified_asset_bytes(
    url: &str,
    expected_size: u64,
    trust: &UpdateTrustAnchor,
) -> Result<Vec<u8>, UpdateError> {
    if expected_size == 0 || expected_size > MAX_ASSET_DOWNLOAD_BYTES as u64 {
        return Err(UpdateError::InvalidAsset("asset size out of allowed download bounds"));
    }
    let bytes = fetch_bounded(url, expected_size as usize, ASSET_FETCH_TIMEOUT_MS, trust)?;
    if bytes.len() as u64 != expected_size {
        return Err(UpdateError::SizeMismatch {
            expected: expected_size,
            actual: bytes.len() as u64,
        });
    }
    Ok(bytes)
}

fn fetch_bounded(
    url: &str,
    max_bytes: usize,
    timeout_ms: i32,
    trust: &UpdateTrustAnchor,
) -> Result<Vec<u8>, UpdateError> {
    validate_https_url(url, trust)?;
    #[cfg(windows)]
    {
        fetch_win::fetch_bounded(url, max_bytes, timeout_ms, trust)
    }
    #[cfg(not(windows))]
    {
        let timeout_secs = (timeout_ms.max(1) as u32).div_ceil(1000).max(1);
        super::fetch_unix::fetch_bounded(url, max_bytes, timeout_secs, trust)
    }
}

/// Extracts a single non-empty `Location` header value; rejects duplicate or empty `Location`.
pub(crate) fn extract_location(headers: &str) -> Result<Option<&str>, UpdateError> {
    let mut found: Option<&str> = None;
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("location") {
                let loc = v.trim();
                if loc.is_empty() || found.is_some() {
                    return Err(UpdateError::DisallowedUrl("duplicate or empty Location header"));
                }
                found = Some(loc);
            }
        }
    }
    Ok(found)
}
