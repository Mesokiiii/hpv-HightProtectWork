//! Sandboxed `hpw-theme://` custom URI scheme handler backed by `new_hpw::app::theme::ThemeStore`.
//!
//! Enforces strict method checks, multi-OS URI normalization (Windows WebView2
//! `http://hpw-theme.localhost/<id>/<path>` and Linux/macOS `hpw-theme://[localhost/]<id>/<path>`),
//! mandatory security headers, and `403`/`404` rejection on any sandbox violation.

#[cfg(windows)]
use new_hpw::app::theme::rewrite_css_scheme;
use new_hpw::app::theme::{ThemeStore, CSP_ASSET};
use tauri::http::{header, Method, Request, Response, StatusCode};

/// Custom Tauri URI scheme name for sandboxed themes.
pub const THEME_SCHEME: &str = "hpw-theme";

/// Computes the OS-appropriate stylesheet URL for `<link id="hpw-theme-link">`.
pub fn stylesheet_url_for_theme(theme_id: &str) -> String {
    if theme_id.is_empty() || theme_id == "default" {
        return String::new();
    }
    #[cfg(windows)]
    {
        format!("http://hpw-theme.localhost/{theme_id}/theme.css")
    }
    #[cfg(not(windows))]
    {
        format!("hpw-theme://localhost/{theme_id}/theme.css")
    }
}

/// Extracts `(theme_id, rel_path)` from any supported Tauri v2 custom-protocol URL form.
///
/// Accepts:
/// - `http://hpw-theme.localhost/<theme_id>/<rel_path>`
/// - `https://hpw-theme.localhost/<theme_id>/<rel_path>`
/// - `hpw-theme://localhost/<theme_id>/<rel_path>`
/// - `hpw-theme://<theme_id>/<rel_path>`
pub fn parse_protocol_uri(raw_uri: &str) -> Option<(&str, &str)> {
    let no_frag = raw_uri.split('#').next().unwrap_or(raw_uri);
    let clean = no_frag.split('?').next().unwrap_or(no_frag);
    if clean.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
        return None;
    }

    let remainder = if let Some(r) = clean.strip_prefix("http://hpw-theme.localhost/") {
        r
    } else if let Some(r) = clean.strip_prefix("https://hpw-theme.localhost/") {
        r
    } else if let Some(r) = clean.strip_prefix("hpw-theme://localhost/") {
        r
    } else if let Some(r) = clean.strip_prefix("hpw-theme://") {
        r
    } else {
        return None;
    };

    let trimmed = remainder.trim_start_matches('/');
    let (theme_id, rel_path) = trimmed.split_once('/')?;
    let rel_path = rel_path.trim_start_matches('/');
    if theme_id.is_empty() || rel_path.is_empty() {
        return None;
    }
    Some((theme_id, rel_path))
}

/// Serves a single `hpw-theme` request strictly through `ThemeStore::resolve_request`.
pub fn handle_theme_request(store: &ThemeStore, req: Request<Vec<u8>>) -> Response<Vec<u8>> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return error_response(StatusCode::FORBIDDEN, b"method not allowed");
    }

    let uri_str = req.uri().to_string();
    let Some((theme_id, rel_path)) = parse_protocol_uri(&uri_str) else {
        return error_response(StatusCode::FORBIDDEN, b"invalid theme uri");
    };

    match store.resolve_request(theme_id, rel_path) {
        Ok(asset) => {
            #[cfg(windows)]
            let asset = {
                let mut asset = asset;
                if asset.content_type.starts_with("text/css") {
                    asset.bytes = rewrite_css_scheme(&asset.bytes, "http://hpw-theme.localhost/");
                }
                asset
            };
            let body = if req.method() == Method::HEAD {
                Vec::new()
            } else {
                asset.bytes
            };
            ok_response(asset.content_type, asset.csp, body)
        }
        Err(err) => {
            let status = StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::FORBIDDEN);
            error_response(status, b"theme asset denied")
        }
    }
}

fn app_cors_origin() -> &'static str {
    #[cfg(windows)]
    {
        "http://tauri.localhost"
    }
    #[cfg(not(windows))]
    {
        "tauri://localhost"
    }
}

fn ok_response(content_type: &'static str, csp: &'static str, body: Vec<u8>) -> Response<Vec<u8>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header("X-Content-Type-Options", "nosniff")
        .header("Content-Security-Policy", csp)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, app_cors_origin())
        .body(body)
        .unwrap_or_else(|_| Response::new(Vec::new()))
}

fn error_response(status: StatusCode, msg: &[u8]) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("X-Content-Type-Options", "nosniff")
        .header("Content-Security-Policy", CSP_ASSET)
        .header(header::CACHE_CONTROL, "no-store")
        .body(msg.to_vec())
        .unwrap_or_else(|_| Response::new(Vec::new()))
}
