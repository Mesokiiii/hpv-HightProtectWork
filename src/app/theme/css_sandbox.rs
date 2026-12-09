//! Single-pass O(N) CSS sanitizer for third-party themes.
//! Neutralizes comment/escape smuggling, `@layer`/`@scope`/`@property`/`!important`,
//! XSS directives, protected & attribute-evasion selectors, high `z-index`, and external URLs.

use super::asset_sandbox::contains_subslice;
use super::css_image_set::validate_css_image_funcs;
use super::css_url::{is_ident_byte, rewrite_css_urls};
use super::quota::{validate_theme_id, ThemeError, MAX_CSS_BYTES};

const MAX_Z_INDEX: u32 = 1000;

/// Security-critical DOM selectors forbidden anywhere in third-party theme stylesheets.
pub const PROTECTED_SELECTORS: &[&str] = &[
    "data-hpw-locked", "hpw-security-modal", "hpw-killswitch-confirm", "hpw-import-confirm",
    "hpw-update-verify", "hpw-trust-banner", "#hwidmodal", "#sidebarkillswitch", "#connectbtn",
    "#subdeletebtn", "[data-hpw-locked",
];

const FORBIDDEN_PATTERNS: &[&[u8]] = &[
    b"@import", b"@namespace", b"@charset", b"@layer", b"@scope", b"@property", b"!important",
    b"-moz-binding", b"javascript:", b"vbscript:", b"<script", b"</style", b"[id*=", b"[class*=", b"[data-hpw",
];

const ATTR_EVASION: &[&[u8]] = &[
    b"id*=", b"class*=", b"data-hpw", b"hpw-", b"hwid", b"killswitch", b"connectbtn", b"subdeletebtn",
];

/// Sanitizes untrusted theme CSS in O(N) time and rewrites local asset URLs to `hpw-theme://`.
pub fn sanitize_theme_css(theme_id: &str, raw_css: &[u8]) -> Result<Vec<u8>, ThemeError> {
    let theme_id = validate_theme_id(theme_id)?;
    if raw_css.len() > MAX_CSS_BYTES { return Err(ThemeError::QuotaExceeded("css exceeds 128 KiB limit")); }
    let slice = raw_css.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw_css);
    if core::str::from_utf8(slice).is_err() { return Err(ThemeError::UnsafeCss("invalid UTF-8 encoding".into())); }
    if slice.iter().any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F) {
        return Err(ThemeError::UnsafeCss("forbidden control or NUL byte".into()));
    }
    let stripped = strip_css_comments(slice)?;
    if stripped.contains(&b'\\') { return Err(ThemeError::UnsafeCss("backslash escapes are forbidden in theme css".into())); }
    let lower: Vec<u8> = stripped.iter().map(u8::to_ascii_lowercase).collect();
    scan_forbidden_tokens(&lower)?; scan_important(&lower)?; scan_attr_selectors(&lower)?; scan_z_index(&lower)?;
    let rewritten = rewrite_css_urls(theme_id, &stripped)?;
    validate_css_image_funcs(theme_id, &rewritten)?;
    if rewritten.len() > MAX_CSS_BYTES { return Err(ThemeError::QuotaExceeded("sanitized css exceeds 128 KiB limit")); }
    Ok(rewritten)
}

fn strip_css_comments(input: &[u8]) -> Result<Vec<u8>, ThemeError> {
    let (mut out, mut i) = (Vec::with_capacity(input.len()), 0);
    while i < input.len() {
        if i + 1 < input.len() && input[i] == b'/' && input[i + 1] == b'*' {
            let rel = input[i + 2..].windows(2).position(|w| w == b"*/")
                .ok_or_else(|| ThemeError::UnsafeCss("unclosed css comment".into()))?;
            i += 4 + rel;
        } else { out.push(input[i]); i += 1; }
    }
    Ok(out)
}

fn scan_forbidden_tokens(lower: &[u8]) -> Result<(), ThemeError> {
    for &pat in FORBIDDEN_PATTERNS {
        if contains_subslice(lower, pat) { return Err(ThemeError::UnsafeCss(format!("forbidden token: {}", core::str::from_utf8(pat).unwrap_or("?")))); }
    }
    if contains_keyword_followed_by(lower, b"expression", b'(') { return Err(ThemeError::UnsafeCss("forbidden token: expression(".into())); }
    if contains_keyword_followed_by(lower, b"behavior", b':') { return Err(ThemeError::UnsafeCss("forbidden token: behavior:".into())); }
    for &sel in PROTECTED_SELECTORS {
        if contains_subslice(lower, sel.as_bytes()) { return Err(ThemeError::UnsafeCss(format!("protected selector forbidden: {sel}"))); }
    }
    Ok(())
}

fn scan_important(lower: &[u8]) -> Result<(), ThemeError> {
    if lower.iter().enumerate().any(|(i, &b)| b == b'!' && trim_start_ws(&lower[i + 1..]).starts_with(b"important")) {
        return Err(ThemeError::UnsafeCss("forbidden token: !important".into()));
    }
    Ok(())
}

fn scan_attr_selectors(lower: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < lower.len() {
        if lower[i] == b'[' {
            if is_forbidden_attr_head(&lower[i + 1..]) { return Err(ThemeError::UnsafeCss("forbidden attribute selector".into())); }
            let mut end = i + 1;
            while end < lower.len() && lower[end] != b']' && lower[end] != b'[' { end += 1; }
            let compact: Vec<u8> = lower[i + 1..end].iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
            if ATTR_EVASION.iter().any(|&tok| contains_subslice(&compact, tok)) { return Err(ThemeError::UnsafeCss("forbidden attribute selector evasion".into())); }
            if end < lower.len() && lower[end] == b'[' { i = end; continue; }
            i = end;
        }
        i += 1;
    }
    Ok(())
}

fn is_forbidden_attr_head(s: &[u8]) -> bool {
    let mut s = trim_start_ws(s);
    if let Some(p) = s.iter().position(|&b| !is_ident_byte(b) && b != b'*') {
        if s[p] == b'|' && s.get(p + 1) != Some(&b'=') { s = trim_start_ws(&s[p + 1..]); }
    }
    let nlen = s.iter().position(|&b| !is_ident_byte(b)).unwrap_or(s.len());
    let name = &s[..nlen];
    if !(name == b"id" || name == b"class" || name.starts_with(b"data-hpw")) { return false; }
    let tail = trim_start_ws(&s[nlen..]);
    tail.is_empty() || matches!(tail[0], b']' | b'=')
        || (tail.len() >= 2 && matches!(tail[0], b'~' | b'|' | b'^' | b'$' | b'*') && tail[1] == b'=')
}

fn scan_z_index(lower: &[u8]) -> Result<(), ThemeError> {
    let (kw, mut i) = (b"z-index", 0);
    while i + kw.len() < lower.len() {
        if lower[i..].starts_with(kw) && (i == 0 || !is_ident_byte(lower[i - 1])) {
            if let Some(tail) = trim_start_ws(&lower[i + kw.len()..]).strip_prefix(b":") {
                let end = tail.iter().position(|&b| matches!(b, b';' | b'}')).unwrap_or(tail.len());
                let val = trim_ws(&tail[..end]);
                let ok_kw = matches!(val, b"auto" | b"inherit" | b"initial" | b"unset" | b"revert");
                let ok_neg = val.starts_with(b"-") && val.len() > 1 && val[1..].iter().all(u8::is_ascii_digit);
                let pos = val.strip_prefix(b"+").unwrap_or(val);
                let ok_pos = !pos.is_empty() && pos.iter().all(u8::is_ascii_digit)
                    && pos.iter().fold(0u32, |n, &d| n.saturating_mul(10).saturating_add((d - b'0') as u32)) <= MAX_Z_INDEX;
                if !(ok_kw || ok_neg || ok_pos) { return Err(ThemeError::UnsafeCss("z-index exceeds maximum 1000".into())); }
                i = lower.len() - tail.len() + end;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

#[inline] fn trim_start_ws(mut s: &[u8]) -> &[u8] { while s.first().is_some_and(u8::is_ascii_whitespace) { s = &s[1..]; } s }
#[inline] fn trim_ws(s: &[u8]) -> &[u8] { let mut s = trim_start_ws(s); while s.last().is_some_and(u8::is_ascii_whitespace) { s = &s[..s.len() - 1]; } s }

fn contains_keyword_followed_by(lower: &[u8], kw: &[u8], delim: u8) -> bool {
    (0..lower.len().saturating_sub(kw.len())).any(|i| {
        lower[i..].starts_with(kw) && (i == 0 || !is_ident_byte(lower[i - 1]))
            && lower[i + kw.len()..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&delim)
    })
}

/// Rewrites canonical `hpw-theme://` prefixes in served CSS (e.g. for Windows WebView2).
pub fn rewrite_css_scheme(css: &[u8], scheme_prefix: &str) -> Vec<u8> {
    const CANON: &[u8] = b"hpw-theme://";
    let (rep, mut out, mut i) = (scheme_prefix.as_bytes(), Vec::with_capacity(css.len() + 64), 0);
    while i < css.len() {
        if css[i..].starts_with(CANON) { out.extend_from_slice(rep); i += CANON.len(); } else { out.push(css[i]); i += 1; }
    }
    out
}
