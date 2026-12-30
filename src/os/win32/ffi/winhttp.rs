//! Dynamic `winhttp.dll` loader (System32-only) and strict OS TLS 1.2/1.3 HTTPS GET client.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

#[cfg(not(windows))]
use crate::os::win32::Win32Error;

/// WinHTTP option constants (`winhttp.h`).
pub const WINHTTP_OPTION_SECURE_PROTOCOLS: u32 = 84;
pub const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
pub const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: u32 = 0;
pub const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2: u32 = 0x0000_0800;
pub const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3: u32 = 0x0000_2000;

/// Result of a synchronous WinHTTP `GET` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinHttpResponse {
    pub status_code: u16,
    pub raw_headers: String,
    pub body: Vec<u8>,
}

/// Validates an RFC 9110 HTTP header field name (`1*tchar`).
#[inline]
pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+'
                        | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                )
        })
}

/// Validates an HTTP header value (rejects CR, LF, NUL, and CTLs except HTAB).
#[inline]
pub(crate) fn has_forbidden_ctl(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

/// Validates host, request target, or user-agent (rejects all ASCII CTLs including HTAB).
#[inline]
pub(crate) fn has_ctl_strict(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

#[cfg(windows)]
pub use super::winhttp_imp::winhttp_get;

/// Non-Windows fallback returning `Err(Win32Error(1))`.
#[cfg(not(windows))]
pub fn winhttp_get(
    _host: &str,
    _port: u16,
    _path_and_query: &str,
    _https: bool,
    _user_agent: &str,
    _extra_headers: &[(String, String)],
    _timeout_ms: i32,
    _max_body_bytes: usize,
) -> Result<WinHttpResponse, Win32Error> {
    Err(Win32Error(1))
}
