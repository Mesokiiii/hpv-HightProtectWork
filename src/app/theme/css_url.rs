//! Single-pass O(N) CSS `url(...)` parser and canonical same-theme rewriter.

use super::quota::{validate_asset_name, ThemeError, MAX_CSS_BYTES};

const FORBIDDEN_URL_TOKENS: &[&str] = &[
    "http:", "https:", "//", "file:", "ftp:", "data:", "blob:", "about:",
    "javascript:", "vbscript:", "..", "\\",
];

/// Rewrites every `url(...)` occurrence to canonical `url("hpw-theme://<theme_id>/<asset>")`.
pub(super) fn rewrite_css_urls(theme_id: &str, css: &[u8]) -> Result<Vec<u8>, ThemeError> {
    let lower: Vec<u8> = css.iter().map(u8::to_ascii_lowercase).collect();
    let mut out = Vec::with_capacity(css.len());
    let mut i = 0;
    while i < css.len() {
        if lower[i..].starts_with(b"url(") && (i == 0 || !is_ident_byte(lower[i - 1])) {
            let (raw_target, next_i) = parse_url_call(css, i + 4)?;
            let safe_asset = validate_url_target(theme_id, raw_target)?;
            out.extend_from_slice(b"url(\"hpw-theme://");
            out.extend_from_slice(theme_id.as_bytes());
            out.push(b'/');
            out.extend_from_slice(safe_asset.as_bytes());
            out.extend_from_slice(b"\")");
            if out.len() > MAX_CSS_BYTES {
                return Err(ThemeError::QuotaExceeded("rewritten css exceeds 128 KiB limit"));
            }
            i = next_i;
        } else {
            out.push(css[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn parse_url_call(css: &[u8], start: usize) -> Result<(&[u8], usize), ThemeError> {
    let len = css.len();
    let mut j = skip_ws(css, start);
    if j >= len {
        return Err(ThemeError::UnsafeCss("unclosed url()".into()));
    }
    if css[j] == b'"' || css[j] == b'\'' {
        let quote = css[j];
        j += 1;
        let t_start = j;
        while j < len && css[j] != quote {
            j += 1;
        }
        if j >= len {
            return Err(ThemeError::UnsafeCss("unclosed quoted url()".into()));
        }
        let close = skip_ws(css, j + 1);
        if close >= len || css[close] != b')' {
            return Err(ThemeError::UnsafeCss("unexpected tokens inside url()".into()));
        }
        Ok((&css[t_start..j], close + 1))
    } else {
        let t_start = j;
        while j < len && css[j] != b')' {
            if matches!(css[j], b'(' | b'"' | b'\'') {
                return Err(ThemeError::UnsafeCss("malformed unquoted url()".into()));
            }
            j += 1;
        }
        if j >= len {
            return Err(ThemeError::UnsafeCss("unclosed url()".into()));
        }
        Ok((trim_ascii_ws(&css[t_start..j]), j + 1))
    }
}

fn validate_url_target<'a>(theme_id: &str, raw: &'a [u8]) -> Result<&'a str, ThemeError> {
    let s = core::str::from_utf8(trim_ascii_ws(raw))
        .map_err(|_| ThemeError::UnsafeCss("non-utf8 url target".into()))?;
    if s.is_empty() {
        return Err(ThemeError::UnsafeCss("empty url() target".into()));
    }
    let low = s.to_ascii_lowercase();
    if let Some(after_scheme) = strip_hpw_theme_scheme(s, &low) {
        return validate_same_theme_tail(theme_id, after_scheme);
    }
    for &bad in FORBIDDEN_URL_TOKENS {
        if low.contains(bad) {
            return Err(ThemeError::UnsafeCss(format!("forbidden url target: {bad}")));
        }
    }
    if s.contains(':') {
        return Err(ThemeError::UnsafeCss("forbidden uri scheme in url()".into()));
    }
    let rel = s.strip_prefix("assets/").unwrap_or(s);
    let (safe, _) = validate_asset_name(rel)
        .map_err(|_| ThemeError::UnsafeCss(format!("invalid url asset: {s}")))?;
    Ok(safe)
}

/// Validates `<target_id>/<safe_asset>` (or `<target_id>/assets/<safe_asset>`) for `theme_id`.
pub(super) fn validate_same_theme_tail<'a>(
    theme_id: &str,
    tail: &'a str,
) -> Result<&'a str, ThemeError> {
    let (target_id, rest) = tail
        .split_once('/')
        .ok_or_else(|| ThemeError::UnsafeCss("malformed hpw-theme:// url".into()))?;
    if target_id != theme_id {
        return Err(ThemeError::UnsafeCss("cross-theme hpw-theme:// url forbidden".into()));
    }
    let rel = rest.strip_prefix("assets/").unwrap_or(rest);
    let (safe, _) = validate_asset_name(rel)
        .map_err(|_| ThemeError::UnsafeCss("invalid asset in hpw-theme:// url".into()))?;
    Ok(safe)
}

#[inline]
pub(super) fn strip_hpw_theme_scheme<'a>(raw: &'a str, lower: &str) -> Option<&'a str> {
    if lower.starts_with("hpw-theme://") { Some(&raw[12..]) } else { None }
}

#[inline]
fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
    i
}

#[inline]
fn trim_ascii_ws(mut b: &[u8]) -> &[u8] {
    while b.first().is_some_and(u8::is_ascii_whitespace) { b = &b[1..]; }
    while b.last().is_some_and(u8::is_ascii_whitespace) { b = &b[..b.len() - 1]; }
    b
}

#[inline]
pub(super) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
