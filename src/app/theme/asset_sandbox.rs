//! Asset type dispatch to CSS, strict PNG/WebP/WOFF2 validators, and SVG sandbox.

use super::bin_validate::{validate_png, validate_webp, validate_woff2};
use super::quota::{ThemeError, MAX_ASSET_BYTES, MAX_CSS_BYTES};
use super::svg_sandbox::validate_svg;

/// Supported static theme content types served from the isolated sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    Css,
    Png,
    Webp,
    Svg,
    Woff2,
}

impl AssetKind {
    /// Returns the exact immutable `Content-Type` header for this asset kind.
    #[inline]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Css => "text/css; charset=utf-8",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
            Self::Svg => "image/svg+xml",
            Self::Woff2 => "font/woff2",
        }
    }
}

/// Validates asset bytes against hard size quotas, binary format parsers, or SVG XSS/XXE rules.
pub fn validate_asset_bytes(kind: AssetKind, bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.is_empty() {
        return Err(ThemeError::UnsafeAsset("empty asset payload".into()));
    }
    let limit = if kind == AssetKind::Css { MAX_CSS_BYTES } else { MAX_ASSET_BYTES };
    if bytes.len() > limit {
        return Err(ThemeError::QuotaExceeded("asset exceeds byte limit"));
    }
    match kind {
        AssetKind::Css => validate_css_bytes_basic(bytes),
        AssetKind::Png => validate_png(bytes),
        AssetKind::Webp => validate_webp(bytes),
        AssetKind::Woff2 => validate_woff2(bytes),
        AssetKind::Svg => validate_svg(bytes),
    }
}

fn validate_css_bytes_basic(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.contains(&0) || core::str::from_utf8(bytes).is_err() {
        return Err(ThemeError::UnsafeCss("invalid utf-8 or NUL byte".into()));
    }
    Ok(())
}

/// Linear zero-regex byte subslice search.
#[inline]
pub(super) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    let mut i = 0;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}
