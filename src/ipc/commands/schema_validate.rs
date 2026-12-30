//! Shared IPC schema field, identifier, URI, and `host:port` validation helpers.

use std::net::Ipv6Addr;

use crate::ipc::IpcError;

/// Maximum byte length for standard string fields (IDs, `host_port`, `hwid`).
pub(super) const MAX_FIELD_LEN: usize = 256;

/// Returns `true` if `s` contains ASCII C0/DEL, C1 (`U+0080..=U+009F`), or bidi control chars.
pub(super) fn has_unsafe_ctrl(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\0'..='\x1F'
                | '\x7F'
                | '\u{0080}'..='\u{009F}'
                | '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    })
}

/// Validates a non-empty bounded string field free of control, C1, and bidi characters.
pub(super) fn validate_field(name: &str, s: &str) -> Result<String, IpcError> {
    if s.is_empty() || s.len() > MAX_FIELD_LEN {
        return Err(IpcError::InvalidSchema(format!(
            "field '{name}' length must be 1..={MAX_FIELD_LEN}"
        )));
    }
    if has_unsafe_ctrl(s) {
        return Err(IpcError::InvalidSchema(format!(
            "field '{name}' contains control or bidi chars"
        )));
    }
    Ok(s.to_owned())
}

/// Validates an identifier (`profile_id`, `theme_id`), rejecting `/`, `\`, `..`, `.`, and `:`.
pub(super) fn validate_id_field(name: &str, s: &str) -> Result<String, IpcError> {
    let out = validate_field(name, s)?;
    if out == "." || out.contains("..") || out.contains(['/', '\\', ':']) {
        return Err(IpcError::InvalidSchema(format!(
            "field '{name}' contains forbidden path/id chars"
        )));
    }
    Ok(out)
}

/// Validates `set_system_proxy.host_port` as `host:port` or `[ipv6]:port` with port `1..=65535`.
pub(super) fn validate_host_port(s: &str) -> Result<String, IpcError> {
    let out = validate_field("host_port", s)?;
    if out.chars().any(char::is_whitespace) {
        return Err(IpcError::InvalidSchema("host_port must not contain whitespace".into()));
    }
    let port_str = if let Some(rest) = out.strip_prefix('[') {
        let (addr, port) = rest
            .split_once("]:")
            .ok_or_else(|| IpcError::InvalidSchema("invalid bracketed host_port".into()))?;
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err(IpcError::InvalidSchema("invalid IPv6 host in host_port".into()));
        }
        port
    } else {
        let (host, port) = out
            .split_once(':')
            .ok_or_else(|| IpcError::InvalidSchema("host_port must be host:port".into()))?;
        let bad_host = host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if bad_host || port.contains(':') {
            return Err(IpcError::InvalidSchema("invalid host in host_port".into()));
        }
        port
    };
    let ok_port = !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p >= 1);
    if !ok_port {
        return Err(IpcError::InvalidSchema("host_port port must be 1..=65535".into()));
    }
    Ok(out)
}