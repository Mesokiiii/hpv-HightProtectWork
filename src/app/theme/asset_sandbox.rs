//! Binary asset magic checks (PNG/WebP/WOFF2)
//! and dispatch to the strict single-pass SVG XSS/XXE/SSRF sanitizer.

use super::quota::{ThemeError, MAX_ASSET_BYTES, MAX_CSS_BYTES};
use super::svg_sandbox::validate_svg;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1A\n";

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

/// Validates asset bytes against hard size quotas, binary magic headers, or SVG XSS/XXE rules.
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

fn validate_png(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.len() < 12 || &bytes[..8] != PNG_MAGIC {
        return Err(ThemeError::UnsafeAsset("invalid PNG signature".into()));
    }
    let tail_iend = bytes.ends_with(b"IEND")
        || (bytes.len() >= 16 && &bytes[bytes.len() - 8..bytes.len() - 4] == b"IEND");
    if !tail_iend {
        return Err(ThemeError::UnsafeAsset("missing trailing PNG IEND chunk".into()));
    }
    Ok(())
}

fn validate_webp(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(ThemeError::UnsafeAsset("invalid RIFF/WEBP header".into()));
    }
    Ok(())
}

fn validate_woff2(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.len() < 4 || &bytes[..4] != b"wOF2" {
        return Err(ThemeError::UnsafeAsset("invalid wOF2 signature".into()));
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
