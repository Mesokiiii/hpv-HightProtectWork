//! Bounded HTTPS manifest and asset fetcher (WinHTTP on Windows, hardened curl on Unix).

use crate::updater::error::UpdateError;
use crate::updater::pipeline::state::UpdateTrustAnchor;
use crate::updater::pipeline::url_guard::validate_https_url;

/// Hard cap for downloaded signed release manifests (256 KiB).
pub const MAX_SIGNED_MANIFEST_BYTES: usize = 256 * 1024;
/// Hard cap for downloaded release binary/installer assets (128 MiB).
pub const MAX_ASSET_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
/// Network timeout for manifest fetches in milliseconds (10 seconds).
pub const FETCH_TIMEOUT_MS: i32 = 10_000;
/// Network timeout for release asset fetches in milliseconds (120 seconds).
pub const ASSET_FETCH_TIMEOUT_MS: i32 = 120_000;
/// Maximum validated HTTPS redirect hops permitted per request.
pub(crate) const MAX_REDIRECTS: usize = 5;
pub(crate) const FETCH_USER_AGENT: &str = "new_hpw-updater/0.1";
const MIN_REDIR_BODY_BYTES: usize = 16 * 1024;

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
        win_http::fetch_bounded(url, max_bytes, timeout_ms, trust)
    }
    #[cfg(not(windows))]
    {
        let timeout_secs = (timeout_ms.max(1) as u32).div_ceil(1000).max(1);
        super::fetch_unix::fetch_bounded(url, max_bytes, timeout_secs, trust)
    }
}

/// Extracts the first non-empty `Location` header value from raw HTTP response headers.
pub(crate) fn extract_location(headers: &str) -> Option<&str> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("location") {
                let loc = v.trim();
                if !loc.is_empty() {
                    return Some(loc);
                }
            }
        }
    }
    None
}

#[cfg(windows)]
mod win_http {
    use std::io::ErrorKind;

    use crate::os::win32::ffi::constants::ERROR_MORE_DATA;
    use crate::os::win32::ffi::winhttp::winhttp_get;
    use crate::updater::error::UpdateError;
    use crate::updater::pipeline::state::UpdateTrustAnchor;
    use crate::updater::pipeline::url_guard::validate_https_url;

    use super::{extract_location, FETCH_USER_AGENT, MAX_REDIRECTS, MIN_REDIR_BODY_BYTES};

    pub(super) fn fetch_bounded(
        initial_url: &str,
        max_bytes: usize,
        timeout_ms: i32,
        trust: &UpdateTrustAnchor,
    ) -> Result<Vec<u8>, UpdateError> {
        let headers = vec![("Accept".to_owned(), "application/octet-stream".to_owned())];
        let read_cap = max_bytes.max(MIN_REDIR_BODY_BYTES);
        let mut current = initial_url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            let parsed = validate_https_url(&current, trust)?;
            let resp = winhttp_get(
                parsed.host,
                parsed.port,
                parsed.path_and_query,
                true,
                FETCH_USER_AGENT,
                &headers,
                timeout_ms,
                read_cap,
            )
            .map_err(|err| {
                if err.code() == ERROR_MORE_DATA {
                    UpdateError::SizeMismatch {
                        expected: max_bytes as u64,
                        actual: (max_bytes as u64).saturating_add(1),
                    }
                } else {
                    UpdateError::Io(err.to_io_error().kind())
                }
            })?;

            if (200..300).contains(&resp.status_code) {
                if resp.body.len() > max_bytes {
                    return Err(UpdateError::SizeMismatch {
                        expected: max_bytes as u64,
                        actual: resp.body.len() as u64,
                    });
                }
                return Ok(resp.body);
            }
            if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
                let loc = extract_location(&resp.raw_headers)
                    .ok_or(UpdateError::DisallowedUrl("redirect missing Location header"))?;
                validate_https_url(loc, trust)?;
                current = loc.to_owned();
                continue;
            }
            return Err(UpdateError::Io(ErrorKind::Other));
        }
        Err(UpdateError::DisallowedUrl("too many HTTPS redirects"))
    }
}
