//! Deep-link parser and confirmation queue (`newhpw://`, `happ://`, VPN URIs).
//!
//! Validates length (`<= 8192 B`), parses in Rust, redacts credentials, and never auto-connects.

use new_hpw::protocol::sub::{parse_http_url, unwrap_subscription_input_url};
use new_hpw::protocol::{parse_proxy_uri, percent_decode};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, EventTarget, Manager, Runtime};

use crate::state::AppBackendState;

/// Hard upper bound on any incoming deep-link or proxy share URI.
pub const MAX_DEEP_LINK_BYTES: usize = 8192;

/// Event emitted exclusively to the `"main"` window when a deep-link awaits confirmation.
pub const EVENT_PENDING_IMPORT: &str = "hpw:pending-import";

const RECOGNIZED_SCHEMES: &[&str] = &[
    "newhpw://", "happ://", "v2raytun://", "hiddify://",
    "vless://", "vmess://", "trojan://", "ss://",
    "wg://", "wireguard://", "hy2://", "hysteria2://", "pqnative://",
];
const SUB_WRAPPERS: &[&str] = &["happ://", "v2raytun://", "hiddify://"];

/// Redacted profile or subscription preview queued for explicit user confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingImport {
    pub raw_uri: String,
    pub scheme: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub security: String,
}

/// Validates and parses an incoming deep-link or direct proxy share URI strictly in Rust.
pub fn parse_pending_import(raw: &str) -> Result<PendingImport, String> {
    let trimmed = raw.trim();
    validate_uri_bytes(trimmed, "URI")?;
    let sub_url = unwrap_subscription_input_url(trimmed);
    if sub_url != trimmed {
        return parse_subscription_pending(sub_url);
    }
    if SUB_WRAPPERS.iter().any(|p| strip_ci(trimmed, p).is_some()) {
        return Err("subscription deep-link must wrap an https:// or http:// URL".to_owned());
    }
    let (inner, wrapped) = unwrap_newhpw_scheme(trimmed)?;
    validate_uri_bytes(&inner, "decoded URI")?;
    if wrapped && (strip_ci(&inner, "https://").is_some() || strip_ci(&inner, "http://").is_some()) {
        return parse_subscription_pending(inner);
    }
    let mut profile = parse_proxy_uri(&inner).map_err(|e| e.to_string())?;
    let pending = PendingImport {
        raw_uri: inner, scheme: profile.kind.as_str().to_owned(), name: profile.name.clone(),
        host: profile.host.clone(), port: profile.port, security: profile.security.clone(),
    };
    profile.zeroize_secrets();
    Ok(pending)
}

fn parse_subscription_pending(inner: String) -> Result<PendingImport, String> {
    validate_uri_bytes(&inner, "decoded subscription URL")?;
    if inner.split('#').next().unwrap_or(&inner).bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("subscription URL contains forbidden whitespace".to_owned());
    }
    let parsed = parse_http_url(&inner).map_err(|e| e.to_string())?;
    let name = inner
        .split_once('#')
        .map(|(_, f)| percent_decode(f).trim().to_owned())
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7F))
        .unwrap_or_else(|| format!("Subscription ({})", parsed.host));
    Ok(PendingImport {
        raw_uri: inner, scheme: "subscription".to_owned(), name,
        host: parsed.host, port: parsed.port,
        security: if parsed.is_https { "tls" } else { "none" }.to_owned(),
    })
}

fn unwrap_newhpw_scheme(uri: &str) -> Result<(String, bool), String> {
    let Some(rest) = strip_ci(uri, "newhpw://") else {
        return Ok((uri.to_owned(), false));
    };
    let (head, query) = rest.split_once('?').map_or((rest, None), |(h, q)| (h, Some(q)));
    if let Some(q) = query {
        for (k, v) in q.split('&').filter_map(|p| p.split_once('=')) {
            if k.eq_ignore_ascii_case("uri") || k.eq_ignore_ascii_case("url") {
                return Ok((percent_decode(v), true));
            }
        }
    }
    for prefix in ["import/", "add/"] {
        if let Some(encoded) = strip_ci(head, prefix) {
            return Ok((percent_decode(encoded), true));
        }
    }
    Err("newhpw:// deep-link must contain ?uri=<proxy_uri> or /import/<proxy_uri>".to_owned())
}

/// Scans process argv for `--deep-link <uri>`, `--deep-link=<uri>`, or a bare scheme URI.
pub fn extract_uri_from_argv(argv: &[String]) -> Option<String> {
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        if arg == "--deep-link" {
            return iter.next().cloned();
        } else if let Some(val) = arg.strip_prefix("--deep-link=") {
            return Some(val.to_owned());
        } else if RECOGNIZED_SCHEMES.iter().any(|p| strip_ci(arg, p).is_some()) {
            return Some(arg.clone());
        }
    }
    None
}

/// Parses `raw`, stores it in `AppBackendState`, and emits `hpw:pending-import` ONLY to `main`.
pub fn enqueue_and_emit<R: Runtime>(app: &AppHandle<R>, raw: &str) -> Result<PendingImport, String> {
    let pending = parse_pending_import(raw)?;
    app.state::<AppBackendState>().set_pending_import(pending.clone());
    let _ = app.emit_to(EventTarget::labeled("main"), EVENT_PENDING_IMPORT, &pending);
    Ok(pending)
}

/// Handles second-instance argv forwarding from `tauri-plugin-single-instance`.
pub fn handle_single_instance_args<R: Runtime>(app: &AppHandle<R>, argv: &[String]) {
    if let Some(uri) = extract_uri_from_argv(argv) {
        let _ = enqueue_and_emit(app, &uri);
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = (win.unminimize(), win.show(), win.set_focus());
    }
}

fn validate_uri_bytes(s: &str, label: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > MAX_DEEP_LINK_BYTES {
        return Err(format!("{label} length must be 1..={MAX_DEEP_LINK_BYTES} bytes"));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!("{label} contains forbidden control characters"));
    }
    Ok(())
}

fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
}
