//! Single-pass validator for CSS `image-set(...)`, `-webkit-image-set(...)`,
//! `image(...)`, and `src(...)` quoted URL arguments.

use super::css_url::{is_ident_byte, strip_hpw_theme_scheme, validate_same_theme_tail};
use super::quota::ThemeError;

/// Hard-rejects any non-`hpw-theme://<theme_id>/<safe_asset>` quoted string inside image funcs.
pub(super) fn validate_css_image_funcs(theme_id: &str, css: &[u8]) -> Result<(), ThemeError> {
    let lower: Vec<u8> = css.iter().map(u8::to_ascii_lowercase).collect();
    let mut i = 0;
    while i < lower.len() {
        let matched = if lower[i..].starts_with(b"image-set(") {
            Some(10usize)
        } else if lower[i..].starts_with(b"image(") && (i == 0 || !is_ident_byte(lower[i - 1])) {
            Some(6usize)
        } else if lower[i..].starts_with(b"src(") && (i == 0 || !is_ident_byte(lower[i - 1])) {
            Some(4usize)
        } else {
            None
        };
        if let Some(len) = matched {
            i = scan_image_func_strings(theme_id, css, i + len)?;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn scan_image_func_strings(theme_id: &str, css: &[u8], start: usize) -> Result<usize, ThemeError> {
    let mut i = start;
    let mut depth = 1usize;
    while i < css.len() && depth > 0 {
        match css[i] {
            b'"' | b'\'' => {
                let q = css[i];
                i += 1;
                let s_start = i;
                while i < css.len() && css[i] != q {
                    i += 1;
                }
                if i >= css.len() {
                    return Err(ThemeError::UnsafeCss("unclosed string in image-set()".into()));
                }
                let val = core::str::from_utf8(&css[s_start..i])
                    .map_err(|_| ThemeError::UnsafeCss("non-utf8 string in image-set()".into()))?;
                let low = val.to_ascii_lowercase();
                let tail = strip_hpw_theme_scheme(val, &low).ok_or_else(|| {
                    ThemeError::UnsafeCss("non-hpw-theme:// string in image-set()".into())
                })?;
                validate_same_theme_tail(theme_id, tail)?;
                i += 1;
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if depth != 0 {
        return Err(ThemeError::UnsafeCss("unclosed image-set()".into()));
    }
    Ok(i)
}
