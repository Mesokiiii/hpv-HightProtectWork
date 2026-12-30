//! Single-pass validator for CSS `image-set(...)`, `-webkit-image-set(...)`,
//! `image(...)`, `src(...)`, `cross-fade(...)`, and `-webkit-cross-fade(...)`.

use super::css_url::{is_ident_byte, strip_hpw_theme_scheme, validate_same_theme_tail};
use super::quota::ThemeError;

const IMAGE_FUNCS: &[&[u8]] = &[
    b"-webkit-image-set(",
    b"image-set(",
    b"-webkit-cross-fade(",
    b"cross-fade(",
    b"image(",
    b"src(",
];

/// Hard-rejects `var()` and non-`hpw-theme://<theme_id>/<safe_asset>` strings inside image funcs.
pub(super) fn validate_css_image_funcs(theme_id: &str, css: &[u8]) -> Result<(), ThemeError> {
    let lower: Vec<u8> = css.iter().map(u8::to_ascii_lowercase).collect();
    let mut i = 0;
    while i < lower.len() {
        let boundary = i == 0 || !is_ident_byte(lower[i - 1]);
        let matched = if boundary {
            IMAGE_FUNCS.iter().find(|f| lower[i..].starts_with(f)).map(|f| f.len())
        } else {
            None
        };
        if let Some(len) = matched {
            i = scan_image_func_body(theme_id, css, &lower, i + len)?;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn scan_image_func_body(theme_id: &str, css: &[u8], lower: &[u8], start: usize) -> Result<usize, ThemeError> {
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
                    return Err(ThemeError::UnsafeCss("unclosed string in image function".into()));
                }
                let val = core::str::from_utf8(&css[s_start..i])
                    .map_err(|_| ThemeError::UnsafeCss("non-utf8 string in image function".into()))?;
                let low = val.to_ascii_lowercase();
                let tail = strip_hpw_theme_scheme(val, &low).ok_or_else(|| {
                    ThemeError::UnsafeCss("non-hpw-theme:// string in image function".into())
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
            b'v' if is_var_call(lower, i) => {
                return Err(ThemeError::UnsafeCss("var() forbidden inside CSS image function".into()));
            }
            _ => i += 1,
        }
    }
    if depth != 0 {
        return Err(ThemeError::UnsafeCss("unclosed CSS image function".into()));
    }
    Ok(i)
}

fn is_var_call(lower: &[u8], i: usize) -> bool {
    if i > 0 && is_ident_byte(lower[i - 1]) {
        return false;
    }
    if !lower[i..].starts_with(b"var") {
        return false;
    }
    let mut j = i + 3;
    while j < lower.len() && lower[j].is_ascii_whitespace() {
        j += 1;
    }
    lower.get(j) == Some(&b'(')
}
