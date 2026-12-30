//! CSS selector, pseudo-element/content, attribute-evasion, z-index, and string URL guards.

use super::asset_sandbox::contains_subslice;
use super::css_url::{is_ident_byte, strip_hpw_theme_scheme, validate_same_theme_tail};
use super::quota::ThemeError;

const MAX_Z_INDEX: u32 = 1000;

/// Security-critical DOM selectors forbidden anywhere in third-party theme stylesheets.
pub const PROTECTED_SELECTORS: &[&str] = &[
    "data-hpw-locked", "hpw-security-modal", "hpw-killswitch-confirm", "hpw-import-confirm",
    "hpw-update-verify", "hpw-trust-banner", "#hwidmodal", "#sidebarkillswitch", "#connectbtn",
    "#subdeletebtn", "[data-hpw-locked", "#kslockdownbanner", "#btn-ks-", "#imp-", "#btn-import-",
    "#hwidlaterbtn", "#hwidallowbtn",
];

const ATTR_EVASION: &[&[u8]] = &[
    b"id*=", b"class*=", b"data-hpw", b"hpw-", b"hwid", b"killswitch", b"connectbtn", b"subdeletebtn",
    b"kslockdown", b"btn-ks-", b"imp-", b"btn-import-", b"hwidlater", b"hwidallow",
    b"aria-modal", b"value^=", b"value*=", b"value$=", b"value~=", b"value|=",
];

const FORBIDDEN_STR_SCHEMES: &[&str] = &["http:", "https:", "data:", "file:", "blob:", "ftp:", "ws:", "wss:", "//"];

pub(super) fn scan_important(lower: &[u8]) -> Result<(), ThemeError> {
    if lower.iter().enumerate().any(|(i, &b)| b == b'!' && trim_start_ws(&lower[i + 1..]).starts_with(b"important")) {
        return Err(ThemeError::UnsafeCss("forbidden token: !important".into()));
    }
    Ok(())
}

pub(super) fn scan_pseudo_and_content(lower: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < lower.len() {
        match lower[i] {
            b'"' | b'\'' => i = skip_quoted(lower, i)?,
            b':' => {
                let rest = if lower.get(i + 1) == Some(&b':') { &lower[i + 2..] } else { &lower[i + 1..] };
                if [&b"before"[..], &b"after"[..]].iter().any(|kw| rest.starts_with(kw) && !rest.get(kw.len()).is_some_and(|&b| is_ident_byte(b))) {
                    return Err(ThemeError::UnsafeCss("forbidden ::before/::after pseudo-element".into()));
                }
                i += 1;
            }
            b'c' if (i == 0 || !is_ident_byte(lower[i - 1])) && lower[i..].starts_with(b"content") => {
                if trim_start_ws(&lower[i + 7..]).starts_with(b":") { return Err(ThemeError::UnsafeCss("content: override forbidden".into())); }
                i += 7;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

pub(super) fn scan_dialog_selector(lower: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < lower.len() {
        if matches!(lower[i], b'"' | b'\'') { i = skip_quoted(lower, i)?; continue; }
        if lower[i..].starts_with(b"dialog") {
            let prev_ok = i == 0 || matches!(lower[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b',' | b'>' | b'+' | b'~' | b'(' | b'}' | b';');
            let next_ok = lower.get(i + 6).is_none_or(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'{' | b',' | b'.' | b'#' | b'[' | b':' | b'>' | b'+' | b'~' | b')'));
            if prev_ok && next_ok { return Err(ThemeError::UnsafeCss("dialog element selector forbidden".into())); }
        }
        i += 1;
    }
    Ok(())
}

pub(super) fn scan_attr_selectors(lower: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < lower.len() {
        if matches!(lower[i], b'"' | b'\'') { i = skip_quoted(lower, i)?; continue; }
        if lower[i] == b'[' {
            if is_forbidden_attr_head(&lower[i + 1..]) { return Err(ThemeError::UnsafeCss("forbidden attribute selector".into())); }
            let mut end = i + 1;
            while end < lower.len() && lower[end] != b']' && lower[end] != b'[' { end += 1; }
            let compact: Vec<u8> = lower[i + 1..end].iter().copied().filter(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'')).collect();
            if ATTR_EVASION.iter().any(|&tok| contains_subslice(&compact, tok)) || [b"role=dialog".as_slice(), b"role*=dialog", b"role~=dialog"].iter().any(|t| contains_subslice(&compact, t)) {
                return Err(ThemeError::UnsafeCss("forbidden attribute selector evasion".into()));
            }
            i = if end < lower.len() && lower[end] == b'[' { end } else { end + 1 };
            continue;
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
    let (name, tail) = (&s[..nlen], trim_start_ws(&s[nlen..]));
    let is_match_op = tail.len() >= 2 && matches!(tail[0], b'~' | b'|' | b'^' | b'$' | b'*') && tail[1] == b'=';
    if matches!(name, b"id" | b"class" | b"aria-modal" | b"hidden" | b"disabled") || name.starts_with(b"data-hpw") {
        return tail.is_empty() || matches!(tail[0], b']' | b'=') || is_match_op;
    }
    name == b"value" && is_match_op
}

pub(super) fn scan_external_strings(theme_id: &str, css: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < css.len() {
        if matches!(css[i], b'"' | b'\'') {
            let end = skip_quoted(css, i)? - 1;
            let val = core::str::from_utf8(&css[i + 1..end]).map_err(|_| ThemeError::UnsafeCss("non-utf8 string".into()))?;
            let low = val.to_ascii_lowercase();
            if let Some(tail) = strip_hpw_theme_scheme(val, &low) { validate_same_theme_tail(theme_id, tail)?; }
            else if FORBIDDEN_STR_SCHEMES.iter().any(|bad| low.contains(bad)) { return Err(ThemeError::UnsafeCss("external URL scheme forbidden".into())); }
            i = end + 1;
        } else { i += 1; }
    }
    Ok(())
}

pub(super) fn scan_z_index(lower: &[u8]) -> Result<(), ThemeError> {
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

fn skip_quoted(buf: &[u8], start: usize) -> Result<usize, ThemeError> {
    let (q, mut i) = (buf[start], start + 1);
    while i < buf.len() && buf[i] != q { i += 1; }
    if i >= buf.len() { Err(ThemeError::UnsafeCss("unclosed css string".into())) } else { Ok(i + 1) }
}
#[inline] pub(super) fn trim_start_ws(mut s: &[u8]) -> &[u8] { while s.first().is_some_and(u8::is_ascii_whitespace) { s = &s[1..]; } s }
#[inline] fn trim_ws(s: &[u8]) -> &[u8] { let mut s = trim_start_ws(s); while s.last().is_some_and(u8::is_ascii_whitespace) { s = &s[..s.len() - 1]; } s }
