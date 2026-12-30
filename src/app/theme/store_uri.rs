//! `hpw-theme://` and Windows WebView2 `http(s)://hpw-theme.localhost/` URI parsers.

use super::asset_sandbox::AssetKind;
use super::quota::{validate_asset_name, validate_theme_id, ThemeError};

/// Parses `hpw-theme://`, `hpw-theme://localhost/`, or `http(s)://hpw-theme.localhost/` URIs.
pub fn parse_theme_uri(uri: &str) -> Result<(&str, &str), ThemeError> {
    const PREFIXES: &[&str] = &[
        "hpw-theme://localhost/",
        "hpw-theme://",
        "http://hpw-theme.localhost/",
        "https://hpw-theme.localhost/",
    ];
    let rest = PREFIXES
        .iter()
        .find_map(|p| strip_prefix_ci(uri, p))
        .ok_or(ThemeError::InvalidId("unsupported theme uri scheme"))?;
    let (id, rel) = rest.split_once('/').ok_or(ThemeError::InvalidAssetName("missing asset path"))?;
    let theme_id = validate_theme_id(id)?;
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains(['?', '#', '\\'])
        || rel.contains("..")
    {
        return Err(ThemeError::InvalidAssetName("unsafe uri path"));
    }
    let _ = parse_rel_path(rel)?;
    Ok((theme_id, rel))
}

/// Parses a request relative path (`"theme.css"`, `"<asset>"`, or `"assets/<asset>"`).
pub(super) fn parse_rel_path(raw: &str) -> Result<(AssetKind, Option<&str>), ThemeError> {
    let rel = raw.strip_prefix('/').unwrap_or(raw);
    if rel == "theme.css" {
        return Ok((AssetKind::Css, None));
    }
    let candidate = rel.strip_prefix("assets/").unwrap_or(rel);
    let (name, kind) = validate_asset_name(candidate)?;
    Ok((kind, Some(name)))
}

#[inline]
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}
