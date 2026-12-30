//! Strict single-pass O(N) SVG XSS/XXE/SSRF/nesting/event-handler validator.

use super::asset_sandbox::contains_subslice;
use super::quota::ThemeError;
use super::svg_attrs::{reject_svg_event_and_style_attrs, reject_svg_external_urls, reject_svg_url_funcs};

const FORBIDDEN_SUBSTRS: &[&[u8]] = &[
    b"javascript:", b"vbscript:", b"data:", b"file:", b"ftp:", b"blob:",
    b"<!entity", b"<!doctype", b"<![cdata[", b"<?xml-stylesheet", b"&#",
];

const FORBIDDEN_TAGS: &[&[u8]] = &[
    b"script", b"foreignobject", b"iframe", b"object", b"embed",
    b"applet", b"meta", b"link", b"base", b"style",
    b"use", b"animate", b"animatetransform", b"animatemotion", b"set", b"a",
    b"image", b"feimage", b"discard", b"handler", b"listener", b"tref", b"mpath",
    b"textpath", b"cursor", b"font-face-uri", b"glyphref", b"color-profile",
    b"audio", b"video", b"source", b"img", b"form", b"input", b"button",
    b"textarea", b"select", b"template", b"noembed", b"noframes", b"noscript",
    b"xmp", b"plaintext", b"frame", b"frameset", b"portal", b"math",
    b"fegaussianblur", b"feturbulence", b"feconvolvematrix", b"femorphology",
];

/// Validates raw SVG bytes for UTF-8, single `<svg>`, XSS, XXE, SSRF, and event handlers.
pub(super) fn validate_svg(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.iter().any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F) {
        return Err(ThemeError::UnsafeAsset("SVG contains forbidden control or NUL byte".into()));
    }
    let text = core::str::from_utf8(bytes)
        .map_err(|_| ThemeError::UnsafeAsset("SVG is not valid UTF-8".into()))?;
    if text.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')) {
        return Err(ThemeError::UnsafeAsset("SVG contains forbidden BiDi control char".into()));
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
    reject_svg_url_funcs(&lower)?;
    reject_svg_event_and_style_attrs(&lower)?;
    Ok(())
}

fn reject_forbidden_svg_tags(lower: &[u8]) -> Result<(), ThemeError> {
    let len = lower.len();
    let (mut i, mut svg_open_count) = (0usize, 0usize);
    while i < len {
        if lower[i] != b'<' { i += 1; continue; }
        let mut j = i + 1;
        while j < len && lower[j].is_ascii_whitespace() { j += 1; }
        let is_close = if j < len && lower[j] == b'/' { j += 1; true } else { false };
        while j < len && lower[j].is_ascii_whitespace() { j += 1; }
        let start = j;
        while j < len && !lower[j].is_ascii_whitespace() && !matches!(lower[j], b'>' | b'/' | b'<') {
            j += 1;
        }
        let full = &lower[start..j];
        let local = full.iter().rposition(|&b| b == b':').map_or(full, |p| &full[p + 1..]);
        if !is_close && local == b"svg" {
            svg_open_count += 1;
            if svg_open_count > 1 {
                return Err(ThemeError::UnsafeAsset("nested <svg> element forbidden".into()));
            }
        }
        if FORBIDDEN_TAGS.contains(&local) {
            let s = core::str::from_utf8(local).unwrap_or("tag");
            return Err(ThemeError::UnsafeAsset(format!("forbidden SVG element: <{s}>")));
        }
        i = j;
    }
    if svg_open_count != 1 {
        return Err(ThemeError::UnsafeAsset("SVG must have exactly one root <svg>".into()));
    }
    Ok(())
}
