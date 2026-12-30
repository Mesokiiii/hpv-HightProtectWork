//! Strict SVG attribute, `xml:base`, `url(#id)`, and URL-scheme smuggling validators.

use super::quota::ThemeError;

const SVG_NS_DQ: &[u8] = b"xmlns=\"http://www.w3.org/2000/svg\"";
const SVG_NS_SQ: &[u8] = b"xmlns='http://www.w3.org/2000/svg'";

pub(super) fn reject_svg_external_urls(lower: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < lower.len() {
        let rest = &lower[i..];
        if i > 0 && lower[i - 1].is_ascii_whitespace() {
            if rest.starts_with(SVG_NS_DQ) { i += SVG_NS_DQ.len(); continue; }
            if rest.starts_with(SVG_NS_SQ) { i += SVG_NS_SQ.len(); continue; }
        }
        if rest.starts_with(b"http:/")
            || rest.starts_with(b"https:/")
            || rest.starts_with(b"//")
            || rest.starts_with(b"/\\")
            || rest.starts_with(b"\\/")
            || rest.starts_with(b"ws://")
            || rest.starts_with(b"wss://")
            || rest.starts_with(b"hpw-theme://")
        {
            return Err(ThemeError::UnsafeAsset("external or cross-theme URL forbidden in SVG".into()));
        }
        i += 1;
    }
    Ok(())
}

pub(super) fn reject_svg_url_funcs(lower: &[u8]) -> Result<(), ThemeError> {
    let mut i = 0;
    while i < lower.len() {
        let boundary = i == 0 || !is_xml_ident(lower[i - 1]);
        if boundary && lower[i..].starts_with(b"url") {
            let mut j = i + 3;
            while j < lower.len() && lower[j].is_ascii_whitespace() { j += 1; }
            if lower.get(j) == Some(&b'(') {
                let start = j + 1;
                let rel_end = lower[start..].iter().position(|&b| b == b')')
                    .ok_or_else(|| ThemeError::UnsafeAsset("unclosed url() in SVG".into()))?;
                let mut inner = &lower[start..start + rel_end];
                while inner.first().is_some_and(u8::is_ascii_whitespace) { inner = &inner[1..]; }
                while inner.last().is_some_and(u8::is_ascii_whitespace) { inner = &inner[..inner.len() - 1]; }
                let id = inner.strip_prefix(b"#").ok_or_else(|| {
                    ThemeError::UnsafeAsset("SVG url() must reference local #id only".into())
                })?;
                if id.is_empty() || !id.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                    return Err(ThemeError::UnsafeAsset("invalid local #id in SVG url()".into()));
                }
                i = start + rel_end + 1;
                continue;
            }
        }
        i += 1;
    }
    Ok(())
}

pub(super) fn reject_svg_event_and_style_attrs(lower: &[u8]) -> Result<(), ThemeError> {
    let len = lower.len();
    let mut i = 0;
    while i + 3 < len {
        let at_word_start = i == 0 || !is_xml_ident(lower[i - 1]);
        if at_word_start && lower[i] == b'o' && lower[i + 1] == b'n' {
            let mut j = i + 2;
            while j < len && lower[j].is_ascii_lowercase() { j += 1; }
            if j > i + 2 && has_eq_after_ws(lower, j) {
                return Err(ThemeError::UnsafeAsset("event handler forbidden in SVG".into()));
            }
        } else if at_word_start && lower[i..].starts_with(b"style") && has_eq_after_ws(lower, i + 5) {
            return Err(ThemeError::UnsafeAsset("inline style attribute forbidden in SVG".into()));
        } else if at_word_start && lower[i..].starts_with(b"xml:base") && has_eq_after_ws(lower, i + 8) {
            return Err(ThemeError::UnsafeAsset("xml:base attribute forbidden in SVG".into()));
        }
        i += 1;
    }
    Ok(())
}

#[inline]
fn has_eq_after_ws(lower: &[u8], mut k: usize) -> bool {
    while k < lower.len() && lower[k].is_ascii_whitespace() { k += 1; }
    lower.get(k) == Some(&b'=')
}

#[inline]
fn is_xml_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b':'
}
