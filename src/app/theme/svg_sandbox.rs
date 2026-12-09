//! Strict single-pass O(N) SVG XSS/XXE/SSRF/event-handler validator.

use super::asset_sandbox::contains_subslice;
use super::quota::ThemeError;

const SVG_NS_DQ: &[u8] = b"xmlns=\"http://www.w3.org/2000/svg\"";
const SVG_NS_SQ: &[u8] = b"xmlns='http://www.w3.org/2000/svg'";

const FORBIDDEN_SUBSTRS: &[&[u8]] = &[
    b"javascript:", b"vbscript:", b"data:", b"file:", b"ftp:", b"blob:",
    b"<!entity", b"<!doctype", b"<![cdata[", b"<?xml-stylesheet", b"&#",
];

const FORBIDDEN_TAGS: &[&[u8]] = &[
    b"script", b"foreignobject", b"iframe", b"object", b"embed",
    b"applet", b"meta", b"link", b"base", b"style",
    b"use", b"animate", b"animatetransform", b"animatemotion", b"set", b"a",
    b"image", b"feimage", b"discard", b"handler", b"listener", b"tref", b"mpath",
];

/// Validates raw SVG bytes for UTF-8, envelope tags, XSS, XXE, SSRF, and event handlers.
pub(super) fn validate_svg(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.iter().any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F) {
        return Err(ThemeError::UnsafeAsset("SVG contains forbidden control or NUL byte".into()));
    }
    if core::str::from_utf8(bytes).is_err() {
        return Err(ThemeError::UnsafeAsset("SVG is not valid UTF-8".into()));
    }
    let lower: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
    if !contains_subslice(&lower, b"<svg") || !contains_subslice(&lower, b"</svg") {
        return Err(ThemeError::UnsafeAsset("SVG missing <svg>...</svg> envelope".into()));
    }
    for &pat in FORBIDDEN_SUBSTRS {
        if contains_subslice(&lower, pat) {
            let name = core::str::from_utf8(pat).unwrap_or("forbidden");
            return Err(ThemeError::UnsafeAsset(format!("forbidden SVG token: {name}")));
        }
    }
    reject_forbidden_svg_tags(&lower)?;
    reject_svg_external_urls(&lower)?;
    reject_svg_event_and_style_attrs(&lower)?;
    Ok(())
}

fn reject_forbidden_svg_tags(lower: &[u8]) -> Result<(), ThemeError> {
    let len = lower.len();
    let mut i = 0;
    while i < len {
        if lower[i] != b'<' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < len && lower[j].is_ascii_whitespace() { j += 1; }
        if j < len && lower[j] == b'/' { j += 1; }
        while j < len && lower[j].is_ascii_whitespace() { j += 1; }
        let start = j;
        while j < len && !lower[j].is_ascii_whitespace() && !matches!(lower[j], b'>' | b'/' | b'<') {
            j += 1;
        }
        let full = &lower[start..j];
        let local = match full.iter().rposition(|&b| b == b':') {
            Some(pos) => &full[pos + 1..],
            None => full,
        };
        if FORBIDDEN_TAGS.contains(&local) {
            let s = core::str::from_utf8(local).unwrap_or("tag");
            return Err(ThemeError::UnsafeAsset(format!("forbidden SVG element: <{s}>")));
        }
        i = j;
    }
    Ok(())
}

fn reject_svg_external_urls(lower: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < lower.len() {
        let rest = &lower[i..];
        if i > 0 && lower[i - 1].is_ascii_whitespace() {
            if rest.starts_with(SVG_NS_DQ) {
                i += SVG_NS_DQ.len();
                continue;
            }
            if rest.starts_with(SVG_NS_SQ) {
                i += SVG_NS_SQ.len();
                continue;
            }
        }
        if rest.starts_with(b"http://") || rest.starts_with(b"https://") || rest.starts_with(b"//") {
            return Err(ThemeError::UnsafeAsset("external URL forbidden in SVG".into()));
        }
        i += 1;
    }
    Ok(())
}

fn reject_svg_event_and_style_attrs(lower: &[u8]) -> Result<(), ThemeError> {
    let len = lower.len();
    let mut i = 0;
    while i + 3 < len {
        let at_word_start = i == 0 || !is_xml_ident(lower[i - 1]);
        if at_word_start && lower[i] == b'o' && lower[i + 1] == b'n' {
            let mut j = i + 2;
            while j < len && lower[j].is_ascii_lowercase() { j += 1; }
            if j > i + 2 {
                let mut k = j;
                while k < len && lower[k].is_ascii_whitespace() { k += 1; }
                if k < len && lower[k] == b'=' {
                    return Err(ThemeError::UnsafeAsset("event handler forbidden in SVG".into()));
                }
            }
        } else if at_word_start && lower[i..].starts_with(b"style") {
            let mut k = i + 5;
            while k < len && lower[k].is_ascii_whitespace() { k += 1; }
            if k < len && lower[k] == b'=' {
                return Err(ThemeError::UnsafeAsset("inline style attribute forbidden in SVG".into()));
            }
        }
        i += 1;
    }
    Ok(())
}

#[inline]
fn is_xml_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
