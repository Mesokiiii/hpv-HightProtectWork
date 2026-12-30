//! Deep-link parser and confirmation queue (`newhpw://`, `happ://`, VPN URIs).
//!
//! Enforces `<= 8192 B`, blocks duplicate `uri=`/`url=` and `http://`, and emits redacted previews.

use new_hpw::protocol::sub::{parse_http_url, unwrap_subscription_input_url};
use new_hpw::protocol::{parse_proxy_uri, percent_decode};
use tauri::{AppHandle, Emitter, EventTarget, Manager, Runtime};

pub use crate::deep_link_dto::{
    generate_pending_id, redact_import_preview, PendingImport, PendingImportDto,
};
use crate::state::AppBackendState;

/// Hard upper bound on any incoming deep-link or proxy share URI.
pub const MAX_DEEP_LINK_BYTES: usize = 8192;
/// Event emitted exclusively to `"main"` carrying a redacted `PendingImportDto`.
pub const EVENT_PENDING_IMPORT: &str = "hpw:pending-import";

const RECOGNIZED_SCHEMES: &[&str] = &[
    "newhpw://", "happ://", "v2raytun://", "hiddify://",
    "vless://", "vmess://", "trojan://", "ss://",
    "wg://", "wireguard://", "hy2://", "hysteria2://", "pqnative://",
];
const SUB_WRAPPERS: &[&str] = &["happ://", "v2raytun://", "hiddify://"];

/// Validates and parses an incoming deep-link or direct proxy share URI strictly in Rust.
pub fn parse_pending_import(raw: &str) -> Result<PendingImport, String> {
    let trimmed = raw.trim();
    validate_uri_bytes(trimmed, "URI")?;
    let sub_url = unwrap_subscription_input_url(trimmed);
    if sub_url != trimmed { return parse_subscription_pending(sub_url); }
    if SUB_WRAPPERS.iter().any(|p| strip_ci(trimmed, p).is_some()) {
        return Err("subscription deep-link must wrap an https:// URL".to_owned());
    }
    let (inner, wrapped) = unwrap_newhpw_scheme(trimmed)?;
    validate_uri_bytes(&inner, "decoded URI")?;
    if strip_ci(&inner, "http://").is_some() {
        return Err("plaintext http:// URLs are forbidden in deep-links".to_owned());
    }
    if wrapped && strip_ci(&inner, "https://").is_some() {
        return parse_subscription_pending(inner);
    }
    let mut profile = parse_proxy_uri(&inner).map_err(|e| e.to_string())?;
    let pending = PendingImport {
        raw_uri: inner, scheme: profile.kind.as_str().to_owned(), name: profile.name.clone(),
        host: profile.host.clone(), port: profile.port, security: profile.security.clone(),
        is_subscription: false,
    };
    profile.zeroize_secrets();
    Ok(pending)
}

fn parse_subscription_pending(inner: String) -> Result<PendingImport, String> {
    validate_uri_bytes(&inner, "decoded subscription URL")?;
    if strip_ci(&inner, "https://").is_none() {
        return Err("subscription deep-link must use https://".to_owned());
    }
    if inner.split('#').next().unwrap_or(&inner).bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("subscription URL contains forbidden whitespace".to_owned());
    }
    let parsed = parse_http_url(&inner).map_err(|e| e.to_string())?;
    if !parsed.is_https {
        return Err("plaintext http:// subscription deep-links are forbidden".to_owned());
    }
    let name = inner.split_once('#').map(|(_, f)| percent_decode(f).trim().to_owned())
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7F))
        .unwrap_or_else(|| format!("Subscription ({})", parsed.host));
    Ok(PendingImport {
        raw_uri: inner, scheme: "subscription".to_owned(), name,
        host: parsed.host, port: parsed.port, security: "tls".to_owned(), is_subscription: true,
    })
}

fn unwrap_newhpw_scheme(uri: &str) -> Result<(String, bool), String> {
    let Some(rest) = strip_ci(uri, "newhpw://") else { return Ok((uri.to_owned(), false)); };
    let (head, query) = rest.split_once('?').map_or((rest, None), |(h, q)| (h, Some(q)));
    if let Some(q) = query {
        let mut found: Option<String> = None;
        for (k, v) in q.split('&').filter_map(|p| p.split_once('=')) {
            if k.eq_ignore_ascii_case("uri") || k.eq_ignore_ascii_case("url") {
                if found.is_some() { return Err("duplicate uri/url parameter in deep-link".to_owned()); }
                found = Some(percent_decode(v));
            }
        }
        if let Some(val) = found { return Ok((val, true)); }
    }
    for prefix in ["import/", "add/"] {
        if let Some(encoded) = strip_ci(head, prefix) { return Ok((percent_decode(encoded), true)); }
    }
    Err("newhpw:// deep-link must contain ?uri=<proxy_uri> or /import/<proxy_uri>".to_owned())
}

/// Scans process argv for `--deep-link <uri>`, `--deep-link=<uri>`, or a bare scheme URI.
pub fn extract_uri_from_argv(argv: &[String]) -> Option<String> {
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        if arg == "--deep-link" { return iter.next().cloned(); }
        if let Some(val) = arg.strip_prefix("--deep-link=") { return Some(val.to_owned()); }
        if RECOGNIZED_SCHEMES.iter().any(|p| strip_ci(arg, p).is_some()) { return Some(arg.clone()); }
    }
    None
}

/// Parses `raw`, stores real URI under a one-time `pendingId`, and emits a redacted preview.
pub fn enqueue_and_emit<R: Runtime>(app: &AppHandle<R>, raw: &str) -> Result<PendingImportDto, String> {
    let pending = parse_pending_import(raw)?;
    let dto = app.state::<AppBackendState>().queue_pending_import(pending);
    let _ = app.emit_to(EventTarget::labeled("main"), EVENT_PENDING_IMPORT, &dto);
    Ok(dto)
}

/// Handles second-instance argv forwarding from `tauri-plugin-single-instance`.
pub fn handle_single_instance_args<R: Runtime>(app: &AppHandle<R>, argv: &[String]) {
    if let Some(uri) = extract_uri_from_argv(argv) { let _ = enqueue_and_emit(app, &uri); }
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
    let (sb, pb) = (s.as_bytes(), prefix.as_bytes());
    (sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb)).then(|| &s[pb.len()..])
}
