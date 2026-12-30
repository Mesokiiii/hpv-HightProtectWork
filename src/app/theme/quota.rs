//! Theme resource quotas, error types,
//! strict theme/asset identifier validation, and deterministic subscription jail IDs.

use std::fmt;

use super::asset_sandbox::AssetKind;

/// Maximum raw and sanitized `theme.css` size (128 KiB).
pub const MAX_CSS_BYTES: usize = 128 * 1024;
/// Maximum single binary/SVG asset size (512 KiB).
pub const MAX_ASSET_BYTES: usize = 512 * 1024;
/// Maximum combined CSS + asset footprint per installed theme (2 MiB).
pub const MAX_THEME_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of assets permitted in a single theme bundle.
pub const MAX_ASSETS_PER_THEME: usize = 32;
/// Maximum number of user-installed themes allowed on disk.
pub const MAX_INSTALLED_THEMES: usize = 32;
/// Maximum combined disk footprint across all user-installed themes (32 MiB).
pub const MAX_GLOBAL_THEME_BYTES: usize = 32 * 1024 * 1024;
/// Maximum ASCII length of a validated theme identifier.
pub const MAX_THEME_ID_LEN: usize = 48;
/// Maximum ASCII length of a validated flat asset filename.
pub const MAX_ASSET_NAME_LEN: usize = 64;

/// Errors returned by the theme and asset sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThemeError {
    InvalidId(&'static str),
    InvalidAssetName(&'static str),
    QuotaExceeded(&'static str),
    UnsafeCss(String),
    UnsafeAsset(String),
    SymlinkRejected,
    NotFound,
    Io(String),
}

impl ThemeError {
    /// Maps sandbox errors to strict HTTP status codes for `hpw-theme://` handlers.
    #[inline]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::Io(_) => 500,
            Self::InvalidId(_)
            | Self::InvalidAssetName(_)
            | Self::QuotaExceeded(_)
            | Self::UnsafeCss(_)
            | Self::UnsafeAsset(_)
            | Self::SymlinkRejected => 403,
        }
    }
}

impl fmt::Display for ThemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(msg) => write!(f, "invalid theme id: {msg}"),
            Self::InvalidAssetName(msg) => write!(f, "invalid asset name: {msg}"),
            Self::QuotaExceeded(msg) => write!(f, "theme quota exceeded: {msg}"),
            Self::UnsafeCss(msg) => write!(f, "unsafe theme css: {msg}"),
            Self::UnsafeAsset(msg) => write!(f, "unsafe theme asset: {msg}"),
            Self::SymlinkRejected => write!(f, "symlink or jail escape rejected"),
            Self::NotFound => write!(f, "theme or asset not found"),
            Self::Io(msg) => write!(f, "theme i/o error: {msg}"),
        }
    }
}

impl std::error::Error for ThemeError {}

/// Returns `true` if `stem` matches a Windows reserved DOS device name.
#[inline]
pub fn is_windows_reserved_stem(stem: &str) -> bool {
    let b = stem.as_bytes();
    if b.len() == 3 {
        return stem.eq_ignore_ascii_case("con")
            || stem.eq_ignore_ascii_case("prn")
            || stem.eq_ignore_ascii_case("aux")
            || stem.eq_ignore_ascii_case("nul");
    }
    b.len() == 4
        && b[3].is_ascii_digit()
        && (b[..3].eq_ignore_ascii_case(b"com") || b[..3].eq_ignore_ascii_case(b"lpt"))
}

/// Validates a theme ID (`1..=48` ASCII `[a-z0-9_-]`, starts with `[a-z0-9]`, non-reserved).
pub fn validate_theme_id(id: &str) -> Result<&str, ThemeError> {
    let b = id.as_bytes();
    if b.is_empty() || b.len() > MAX_THEME_ID_LEN {
        return Err(ThemeError::InvalidId("length must be 1..=48"));
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return Err(ThemeError::InvalidId("must start with [a-z0-9]"));
    }
    if !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-') {
        return Err(ThemeError::InvalidId("only [a-z0-9_-] allowed"));
    }
    if is_windows_reserved_stem(id) {
        return Err(ThemeError::InvalidId("reserved device name"));
    }
    Ok(id)
}

/// Validates a flat asset filename (`1..=64` ASCII `[a-z0-9._-]`, single safe extension).
pub fn validate_asset_name(name: &str) -> Result<(&str, AssetKind), ThemeError> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > MAX_ASSET_NAME_LEN {
        return Err(ThemeError::InvalidAssetName("length must be 1..=64"));
    }
    let mut dot_pos: Option<usize> = None;
    for (idx, &ch) in b.iter().enumerate() {
        if ch == b'.' {
            if dot_pos.is_some() {
                return Err(ThemeError::InvalidAssetName("multiple dots forbidden"));
            }
            dot_pos = Some(idx);
        } else if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'_' || ch == b'-') {
            return Err(ThemeError::InvalidAssetName("only [a-z0-9._-] allowed"));
        }
    }
    let dot = dot_pos.ok_or(ThemeError::InvalidAssetName("missing file extension"))?;
    if dot == 0 || dot + 1 >= b.len() {
        return Err(ThemeError::InvalidAssetName("empty stem or extension"));
    }
    if is_windows_reserved_stem(&name[..dot]) {
        return Err(ThemeError::InvalidAssetName("reserved device name"));
    }
    let kind = match &name[dot + 1..] {
        "png" => AssetKind::Png,
        "webp" => AssetKind::Webp,
        "svg" => AssetKind::Svg,
        "woff2" => AssetKind::Woff2,
        _ => return Err(ThemeError::InvalidAssetName("unsupported extension")),
    };
    Ok((name, kind))
}

/// Derives a deterministic isolated theme jail ID (`"sub-" + blake3(sub_key)[..16 hex]`).
pub fn theme_id_for_subscription(sub_key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = crate::crypto::hash::blake3_hash(sub_key.as_bytes());
    let mut out = [0u8; 20];
    out[..4].copy_from_slice(b"sub-");
    for i in 0..8 {
        out[4 + i * 2] = HEX[(digest[i] >> 4) as usize];
        out[5 + i * 2] = HEX[(digest[i] & 0x0F) as usize];
    }
    String::from_utf8(out.to_vec()).expect("ascii hex")
}
