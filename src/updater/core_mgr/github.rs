//! Strict HTTPS upstream URL allowlist and release tag comparison for core/geodata.

use core::cmp::Ordering;

use crate::updater::error::UpdateError;
use crate::updater::manifest::format::{SemVer, MAX_URL_LEN};

/// Official GitHub release URL prefixes permitted for core binaries and routing rules.
pub const XRAY_RELEASES_PREFIX: &str = "https://github.com/XTLS/Xray-core/releases/";
pub const SINGBOX_RELEASES_PREFIX: &str = "https://github.com/SagerNet/sing-box/releases/";
pub const GEODATA_RELEASES_PREFIX: &str = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/";

/// Verified upstream repository matched by [`validate_release_url`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedUpstream {
    XrayCore,
    SingBox,
    V2rayRulesDat,
}

/// Parsed upstream release tag (either semantic version or numeric timestamp tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseTag {
    SemVer(SemVer),
    Numeric(u64),
}

impl ReleaseTag {
    /// Parses a GitHub release tag (`v1.8.24`, `1.10.2`, or geodata `202412082210`).
    pub fn parse(raw: &str) -> Result<Self, UpdateError> {
        let tag = raw.trim();
        if tag.is_empty() || tag.len() > 32 {
            return Err(UpdateError::InvalidVersion("release tag length out of bounds"));
        }
        if tag.bytes().all(|b| b.is_ascii_digit()) {
            let num = tag
                .parse::<u64>()
                .map_err(|_| UpdateError::InvalidVersion("numeric tag overflow"))?;
            return Ok(Self::Numeric(num));
        }
        Ok(Self::SemVer(SemVer::parse(tag)?))
    }

    /// Compares two release tags of matching family; rejects mixed SemVer vs numeric tags.
    pub fn try_cmp(&self, other: &Self) -> Result<Ordering, UpdateError> {
        match (self, other) {
            (Self::SemVer(a), Self::SemVer(b)) => Ok(a.cmp(b)),
            (Self::Numeric(a), Self::Numeric(b)) => Ok(a.cmp(b)),
            _ => Err(UpdateError::InvalidVersion("incompatible release tag formats")),
        }
    }
}

/// Validates that `url` strictly targets one of the three official HTTPS GitHub release trees.
///
/// Rejects HTTP, rogue hosts, userinfo (`@`), backslashes, query/fragment injection,
/// path traversal (`..`, `.`), empty path segments (`//`), and percent-encoded separators.
pub fn validate_release_url(url: &str) -> Result<AllowedUpstream, UpdateError> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err(UpdateError::DisallowedUrl("URL length out of bounds"));
    }
    if !url.starts_with("https://") {
        return Err(UpdateError::DisallowedUrl("non-HTTPS scheme rejected"));
    }
    if url.bytes().any(|b| {
        b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'@' | b'?' | b'#' | b'[' | b']')
    }) {
        return Err(UpdateError::DisallowedUrl("disallowed URL character"));
    }

    let (upstream, tail) = if let Some(t) = url.strip_prefix(XRAY_RELEASES_PREFIX) {
        (AllowedUpstream::XrayCore, t)
    } else if let Some(t) = url.strip_prefix(SINGBOX_RELEASES_PREFIX) {
        (AllowedUpstream::SingBox, t)
    } else if let Some(t) = url.strip_prefix(GEODATA_RELEASES_PREFIX) {
        (AllowedUpstream::V2rayRulesDat, t)
    } else {
        return Err(UpdateError::DisallowedUrl("host or repository not in allowlist"));
    };

    if tail.is_empty() || tail.ends_with('/') {
        return Err(UpdateError::DisallowedUrl("missing release asset path"));
    }
    if has_encoded_traversal(tail) {
        return Err(UpdateError::DisallowedUrl("percent-encoded separator or dot rejected"));
    }
    for seg in tail.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(UpdateError::DisallowedUrl("invalid or traversal path segment"));
        }
    }
    Ok(upstream)
}

/// Compares `candidate_tag` against `current_tag` using strict tag ordering.
pub fn compare_release_tags(current_tag: &str, candidate_tag: &str) -> Result<Ordering, UpdateError> {
    let cur = ReleaseTag::parse(current_tag)?;
    let cand = ReleaseTag::parse(candidate_tag)?;
    cand.try_cmp(&cur)
}

/// Returns `true` iff `candidate_tag` is strictly newer than `current_tag`.
pub fn is_tag_newer(current_tag: &str, candidate_tag: &str) -> Result<bool, UpdateError> {
    Ok(compare_release_tags(current_tag, candidate_tag)? == Ordering::Greater)
}

/// Rejects `%00`, `%2e` (`.`), `%2f` (`/`), `%5c` (`\`), and malformed percent escapes.
fn has_encoded_traversal(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return true;
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return true;
            };
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || matches!(decoded, b'.' | b'/' | b'\\' | b'@' | b'?' | b'#') {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
