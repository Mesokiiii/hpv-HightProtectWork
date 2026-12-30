//! Provider-scoped `sub_id` derivation, mirror failover, and proxy-assisted refresh.

use core::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::crypto::hash::{blake3_hash, Blake3Hasher};
use crate::protocol::sub::ssrf_guard::validate_public_https_url;
use crate::protocol::{
    fetch_https_subscription, parse_http_url,
    FetchedSubscription, SubscriptionMeta, SubscriptionRequestOptions,
};

const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const PROXY_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Computes a deterministic, provider-isolated immutable subscription ID (`"sub-" + 16 hex`).
/// Combines `BLAKE3(canonical_origin)` with `stable_sub_id` / `provider_id` so Provider A
/// cannot spoof Provider B's `Profile-Title` or `ProviderId` to delete Provider B's servers.
pub(super) fn compute_stable_sub_id(url: &str, meta: &SubscriptionMeta) -> String {
    let (origin, norm_url) = canonical_origin_and_url(url);
    let scoped = meta.stable_sub_id.as_deref().filter(|s| !s.is_empty())
        .or_else(|| meta.provider_id.as_deref().filter(|s| !s.is_empty()));
    let mut hasher = Blake3Hasher::new();
    hasher.update(b"NHPW-SUB-ID-V1\0");
    if let Some(id) = scoped {
        hasher.update(&blake3_hash(origin.as_bytes()));
        hasher.update(b"\0");
        hasher.update(id.as_bytes());
    } else {
        hasher.update(norm_url.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(20);
    out.push_str("sub-");
    for &b in &digest[..8] { let _ = write!(out, "{b:02x}"); }
    out
}

/// Fetches a subscription across deduplicated `[primary_url] + extra_mirrors`, falling back
/// to a local proxy on `127.0.0.1:{active_proxy_port}` when all direct attempts fail.
pub(super) fn fetch_with_failover(
    primary_url: &str,
    extra_mirrors: &[String],
    opts: &SubscriptionRequestOptions,
    active_proxy_port: Option<u16>,
) -> Result<(String, FetchedSubscription), String> {
    let candidates = dedup_candidates(primary_url, extra_mirrors);
    if candidates.is_empty() { return Err("subscription URL blocked by public HTTPS policy".to_owned()); }
    let mut last_err = String::from("subscription fetch failed");
    for cand in &candidates {
        match fetch_https_subscription(cand, opts) {
            Ok(fetched) if (200..=299).contains(&fetched.status_code) => return Ok((cand.clone(), fetched)),
            Ok(fetched) => last_err = format!("subscription HTTP status {}", fetched.status_code),
            Err(err) => last_err = err.to_string(),
        }
    }
    if let Some(port) = active_proxy_port.filter(|&p| p > 0) {
        return fetch_via_local_proxy_fallback(&candidates[0], opts, port, &last_err);
    }
    Err(last_err)
}

fn fetch_via_local_proxy_fallback(
    url: &str, _opts: &SubscriptionRequestOptions, port: u16, direct_err: &str,
) -> Result<(String, FetchedSubscription), String> {
    let valid = validate_public_https_url(url)
        .map_err(|e| format!("{direct_err}; proxy URL blocked: {e}"))?;
    let parsed = parse_http_url(&valid).map_err(|e| format!("{direct_err}; proxy URL invalid: {e}"))?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, PROXY_CONNECT_TIMEOUT)
        .map_err(|e| format!("{direct_err}; local proxy 127.0.0.1:{port} unreachable: {e}"))?;
    let _ = stream.set_read_timeout(Some(PROXY_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROXY_IO_TIMEOUT));
    let req = format!("CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n", parsed.host, parsed.port, parsed.host, parsed.port);
    stream.write_all(req.as_bytes()).map_err(|e| format!("{direct_err}; proxy CONNECT write failed: {e}"))?;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).map_err(|e| format!("{direct_err}; proxy CONNECT read failed: {e}"))?;
    let line = core::str::from_utf8(&buf[..n]).unwrap_or("").lines().next().unwrap_or("");
    if line.contains(" 200") {
        Err(format!("{direct_err}; local proxy 127.0.0.1:{port} CONNECT tunnel reachable (enable system proxy or TUN for HTTPS refresh)"))
    } else {
        Err(format!("{direct_err}; local proxy 127.0.0.1:{port} CONNECT rejected ({line})"))
    }
}

fn dedup_candidates(primary_url: &str, extra_mirrors: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(1 + extra_mirrors.len());
    if let Ok(primary) = validate_public_https_url(primary_url) { out.push(primary); }
    for m in extra_mirrors {
        if let Ok(valid) = validate_public_https_url(m) {
            if !out.iter().any(|u| u == &valid) { out.push(valid); }
        }
    }
    out
}

fn canonical_origin_and_url(url: &str) -> (String, String) {
    match parse_http_url(url) {
        Ok(p) => {
            let origin = format!("{}://{}:{}", if p.is_https { "https" } else { "http" }, p.host.to_ascii_lowercase(), p.port);
            let full = format!("{origin}{}", p.path_and_query);
            (origin, full)
        }
        Err(_) => {
            let trimmed = url.trim().to_ascii_lowercase();
            (trimmed.clone(), trimmed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_sub_id_isolates_origins_and_dedups_mirrors() {
        let mut meta = SubscriptionMeta { provider_id: Some("brand-vpn".into()), profile_title: Some("MyVPN".into()), ..Default::default() };
        let id_good = compute_stable_sub_id("https://good.example/sub/tok1", &meta);
        let id_evil = compute_stable_sub_id("https://evil.example/sub/tok1", &meta);
        assert!(id_good.starts_with("sub-") && id_good.len() == 20 && id_good != id_evil);
        meta.profile_title = Some("RenamedTitle".into());
        assert_eq!(id_good, compute_stable_sub_id("https://GOOD.EXAMPLE:443/sub/tok1", &meta));
        let cands = dedup_candidates(
            "https://a.test/s",
            &["https://a.test/s".into(), "https://b.test/s".into(), "http://c.test/s".into(), "https://127.0.0.1/s".into(), "ftp://bad".into()],
        );
        assert_eq!(cands, vec!["https://a.test/s", "https://b.test/s"]);
        assert!(dedup_candidates("http://a.test/s", &[]).is_empty());
    }
}
