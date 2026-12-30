//! Strict DNS allowlist and DPI fragment token validators for [`AppSettingsV2`].

use std::net::IpAddr;

use crate::protocol::sub::ssrf_guard::{is_public_ip, validate_public_https_url};
use crate::storage::StorageError;

const MAX_DNS_LEN: usize = 2048;
const MAX_DPI_FIELD_LEN: usize = 32;

/// Allows only public `https://` / `https+local://` DoH URLs or public IP literals.
pub(super) fn validate_dns_servers(raw: &str) -> Result<(), StorageError> {
    if raw.len() > MAX_DNS_LEN {
        return Err(StorageError::InvalidFormat("dns_servers exceeds 2048 B"));
    }
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let b = line.as_bytes();
        if b.len() > 256 || b.iter().any(|&c| c <= 0x20 || c >= 0x7F || matches!(c, b'"' | b'\'' | b'\\')) {
            return Err(StorageError::InvalidFormat("invalid dns server entry"));
        }
        if b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://") {
            validate_public_https_url(line).map_err(|_| StorageError::InvalidFormat("unsafe DoH URL"))?;
        } else if b.len() >= 14 && b[..14].eq_ignore_ascii_case(b"https+local://") {
            validate_public_https_url(&format!("https://{}", &line[14..]))
                .map_err(|_| StorageError::InvalidFormat("unsafe https+local DoH URL"))?;
        } else {
            let ip: IpAddr = line
                .parse()
                .map_err(|_| StorageError::InvalidFormat("dns server must be public DoH URL or public IP"))?;
            if !is_public_ip(ip) {
                return Err(StorageError::InvalidFormat("non-public DNS server IP forbidden"));
            }
        }
    }
    Ok(())
}

/// Matches `xray_options::validate_frag_tuple` for ranges and allows `tlshello` or ranges for packets.
pub(super) fn validate_dpi_token(s: &str, range_only: bool) -> Result<(), StorageError> {
    let ok = !s.is_empty() && s.len() <= MAX_DPI_FIELD_LEN && if range_only {
        is_range_spec(s)
    } else {
        s.split(',').all(|seg| !seg.is_empty() && (is_range_spec(seg) || seg == "tlshello"))
    };
    if !ok {
        return Err(StorageError::InvalidFormat("invalid dpi field syntax"));
    }
    Ok(())
}

fn is_range_spec(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_DPI_FIELD_LEN {
        return false;
    }
    match s.split_once('-') {
        Some((a, b)) => parse_u32(a).zip(parse_u32(b)).is_some_and(|(lo, hi)| lo <= hi),
        None => parse_u32(s).is_some(),
    }
}

fn parse_u32(s: &str) -> Option<u32> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}
