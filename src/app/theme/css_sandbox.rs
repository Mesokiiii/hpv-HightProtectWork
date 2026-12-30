//! Single-pass O(N) CSS sanitizer for third-party themes.
//! Neutralizes comment/escape smuggling, BiDi controls, `@layer`/`@scope`/`@property`/`!important`,
//! XSS directives, protected/dialog/data-sync selectors, `::before`/`::after`/`content:`, and external URLs.

use super::asset_sandbox::contains_subslice;
use super::css_image_set::validate_css_image_funcs;
use super::css_selectors::{
    scan_attr_selectors, scan_dialog_selector, scan_external_strings, scan_important,
    scan_pseudo_and_content, scan_z_index,
};
use super::css_url::{is_ident_byte, rewrite_css_urls};
use super::quota::{validate_theme_id, ThemeError, MAX_CSS_BYTES};

pub use super::css_selectors::PROTECTED_SELECTORS;

const FORBIDDEN_PATTERNS: &[&[u8]] = &[
    b"@import", b"@namespace", b"@charset", b"@layer", b"@scope", b"@property", b"!important",
    b"-moz-binding", b"javascript:", b"vbscript:", b"<script", b"</style", b"[id*=", b"[class*=", b"[data-hpw",
];

/// Sanitizes untrusted theme CSS in O(N) time and rewrites local asset URLs to `hpw-theme://`.
pub fn sanitize_theme_css(theme_id: &str, raw_css: &[u8]) -> Result<Vec<u8>, ThemeError> {
    let theme_id = validate_theme_id(theme_id)?;
    if raw_css.len() > MAX_CSS_BYTES { return Err(ThemeError::QuotaExceeded("css exceeds 128 KiB limit")); }
    let slice = raw_css.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw_css);
    let text = core::str::from_utf8(slice).map_err(|_| ThemeError::UnsafeCss("invalid UTF-8 encoding".into()))?;
    if slice.iter().any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F) {
        return Err(ThemeError::UnsafeCss("forbidden control or NUL byte".into()));
    }
    if text.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')) {
        return Err(ThemeError::UnsafeCss("forbidden BiDi control character".into()));
    }
    let stripped = strip_css_comments(slice)?;
    if stripped.contains(&b'\\') {
        return Err(ThemeError::UnsafeCss("backslash escapes are forbidden in theme css".into()));
    }
    let lower: Vec<u8> = stripped.iter().map(u8::to_ascii_lowercase).collect();
    scan_forbidden_tokens(&lower)?;
    scan_important(&lower)?;
    scan_pseudo_and_content(&lower)?;
    scan_dialog_selector(&lower)?;
    scan_attr_selectors(&lower)?;
    scan_z_index(&lower)?;
    let rewritten = rewrite_css_urls(theme_id, &stripped)?;
    scan_external_strings(theme_id, &rewritten)?;
    validate_css_image_funcs(theme_id, &rewritten)?;
    if rewritten.len() > MAX_CSS_BYTES {
        return Err(ThemeError::QuotaExceeded("sanitized css exceeds 128 KiB limit"));
    }
    Ok(rewritten)
}

fn strip_css_comments(input: &[u8]) -> Result<Vec<u8>, ThemeError> {
    let (mut out, mut i) = (Vec::with_capacity(input.len()), 0);
    while i < input.len() {
        if matches!(input[i], b'"' | b'\'') {
            let q = input[i];
            out.push(q);
            i += 1;
            while i < input.len() && input[i] != q {
                if input[i] == b'\\' && i + 1 < input.len() {
                    out.push(input[i]);
                    out.push(input[i + 1]);
                    i += 2;
                } else {
                    out.push(input[i]);
                    i += 1;
                }
            }
            if i >= input.len() {
                return Err(ThemeError::UnsafeCss("unclosed css string".into()));
            }
            out.push(q);
            i += 1;
        } else if i + 1 < input.len() && input[i] == b'/' && input[i + 1] == b'*' {
            let rel = input[i + 2..].windows(2).position(|w| w == b"*/")
                .ok_or_else(|| ThemeError::UnsafeCss("unclosed css comment".into()))?;
            i += 4 + rel;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn scan_forbidden_tokens(lower: &[u8]) -> Result<(), ThemeError> {
    for &pat in FORBIDDEN_PATTERNS {
        if contains_subslice(lower, pat) {
            return Err(ThemeError::UnsafeCss(format!("forbidden token: {}", core::str::from_utf8(pat).unwrap_or("?"))));
        }
    }
    if contains_keyword_followed_by(lower, b"expression", b'(') {
        return Err(ThemeError::UnsafeCss("forbidden token: expression(".into()));
    }
    if contains_keyword_followed_by(lower, b"behavior", b':') {
        return Err(ThemeError::UnsafeCss("forbidden token: behavior:".into()));
    }
    for &sel in PROTECTED_SELECTORS {
        if contains_subslice(lower, sel.as_bytes()) {
            return Err(ThemeError::UnsafeCss(format!("protected selector forbidden: {sel}")));
        }
    }
    Ok(())
}

fn contains_keyword_followed_by(lower: &[u8], kw: &[u8], delim: u8) -> bool {
    (0..lower.len().saturating_sub(kw.len())).any(|i| {
        lower[i..].starts_with(kw) && (i == 0 || !is_ident_byte(lower[i - 1]))
            && lower[i + kw.len()..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&delim)
    })
}

/// Rewrites canonical `hpw-theme://` prefixes (case-insensitive) in served CSS.
pub fn rewrite_css_scheme(css: &[u8], scheme_prefix: &str) -> Vec<u8> {
    const CANON: &[u8] = b"hpw-theme://";
    let (rep, mut out, mut i) = (scheme_prefix.as_bytes(), Vec::with_capacity(css.len() + 64), 0);
    while i < css.len() {
        if i + CANON.len() <= css.len() && css[i..i + CANON.len()].eq_ignore_ascii_case(CANON) {
            out.extend_from_slice(rep);
            i += CANON.len();
        } else {
            out.push(css[i]);
            i += 1;
        }
    }
    out
}
