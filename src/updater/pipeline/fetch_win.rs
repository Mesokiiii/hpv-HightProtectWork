//! Bounded Windows WinHTTP HTTPS fetcher with duplicate-Location and header-overflow guards.

use std::io::ErrorKind;

use crate::os::win32::ffi::constants::ERROR_MORE_DATA;
use crate::os::win32::ffi::winhttp::winhttp_get;
use crate::updater::error::UpdateError;
use crate::updater::pipeline::state::UpdateTrustAnchor;
use crate::updater::pipeline::url_guard::validate_https_url;

use super::{
    extract_location, FETCH_USER_AGENT, MAX_HEADER_BYTES, MAX_REDIRECTS, MIN_REDIR_BODY_BYTES,
};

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
                UpdateError::Io(ErrorKind::InvalidData)
            } else {
                UpdateError::Io(err.to_io_error().kind())
            }
        })?;

        if resp.raw_headers.len() > MAX_HEADER_BYTES {
            return Err(UpdateError::Io(ErrorKind::InvalidData));
        }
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
            let loc = extract_location(&resp.raw_headers)?
                .ok_or(UpdateError::DisallowedUrl("redirect missing Location header"))?;
            validate_https_url(loc, trust)?;
            current = loc.to_owned();
            continue;
        }
        return Err(UpdateError::Io(ErrorKind::Other));
    }
    Err(UpdateError::DisallowedUrl("too many HTTPS redirects"))
}
