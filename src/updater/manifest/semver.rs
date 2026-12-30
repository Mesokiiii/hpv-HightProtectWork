//! Strict three-component semantic version with branchless bit-packed ordering.

use core::fmt;

use crate::updater::error::UpdateError;

/// Strict semantic version `(major, minor, patch)` with total lexicographical `Ord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer(pub u16, pub u16, pub u16);

impl SemVer {
    /// Constructs a semantic version from `(major, minor, patch)`.
    #[inline]
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self(major, minor, patch)
    }

    /// Bit-packs `(major, minor, patch)` into a sortable 48-bit key for O(1) comparison.
    #[inline]
    pub const fn pack_u64(&self) -> u64 {
        ((self.0 as u64) << 32) | ((self.1 as u64) << 16) | (self.2 as u64)
    }

    /// Returns `true` iff `self` is strictly newer than `other` (anti-downgrade guard).
    #[inline]
    pub const fn is_newer_than(&self, other: Self) -> bool {
        self.pack_u64() > other.pack_u64()
    }

    /// Returns `true` iff `self` is greater than or equal to `other`.
    #[inline]
    pub const fn is_at_least(&self, other: Self) -> bool {
        self.pack_u64() >= other.pack_u64()
    }

    /// Parses strict `MAJOR.MINOR.PATCH` with optional leading `v` or `V`.
    pub fn parse(raw: &str) -> Result<Self, UpdateError> {
        let trimmed = raw
            .strip_prefix('v')
            .or_else(|| raw.strip_prefix('V'))
            .unwrap_or(raw);
        let mut parts = trimmed.split('.');
        let major = parse_u16_digits(parts.next())?;
        let minor = parse_u16_digits(parts.next())?;
        let patch = parse_u16_digits(parts.next())?;
        if parts.next().is_some() {
            return Err(UpdateError::InvalidVersion("too many dot-separated components"));
        }
        Ok(Self(major, minor, patch))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[inline]
fn parse_u16_digits(part: Option<&str>) -> Result<u16, UpdateError> {
    let s = part.ok_or(UpdateError::InvalidVersion("missing version component"))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::InvalidVersion("non-digit version component"));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(UpdateError::InvalidVersion("leading zero in version component"));
    }
    s.parse::<u16>()
        .map_err(|_| UpdateError::InvalidVersion("version component overflow"))
}
