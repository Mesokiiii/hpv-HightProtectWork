//! Xray binary discovery, SHA3-512 caching, ephemeral port allocation, and readiness probing.

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use super::secret_redact::{redact_sensitive_text, redact_uris};
use super::sub_import::preview_text;
use crate::os::net::tun_os::is_process_elevated;
use crate::storage::config_gen::{
    compute_file_sha3_512, verify_executable_path, CoreSupervisor, DEFAULT_ALLOWED_BINARIES,
};

const XRAY_READY_TIMEOUT: Duration = Duration::from_secs(3);
const XRAY_POLL_INTERVAL: Duration = Duration::from_millis(25);
const XRAY_PROBE_TIMEOUT: Duration = Duration::from_millis(60);

/// Cached `(canon_exe_path, file_len, mtime_nanos, sha3_512)` tuple avoiding duplicate hashing.
pub(super) type Sha3Cache = Option<(PathBuf, u64, u128, [u8; 64])>;

/// Reserves two distinct free ephemeral loopback ports avoiding `avoid` ports.
pub(super) fn alloc_slot_ports(avoid: &[u16]) -> Result<(u16, u16), String> {
    for _ in 0..8 {
        let l_http = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to allocate slot HTTP port: {e}"))?;
        let l_socks = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to allocate slot SOCKS port: {e}"))?;
        let http_port = l_http.local_addr().map_err(|e| format!("slot HTTP addr error: {e}"))?.port();
        let socks_port = l_socks.local_addr().map_err(|e| format!("slot SOCKS addr error: {e}"))?.port();
        drop(l_http);
        drop(l_socks);
        if http_port != socks_port && !avoid.contains(&http_port) && !avoid.contains(&socks_port) {
            return Ok((http_port, socks_port));
        }
    }
    Err("failed to allocate two distinct free loopback ports for A/B slot".to_string())
}

/// Locates an allowlisted `xray.exe` alongside the executable (or `<data_dir>/core` if unelevated).
pub(super) fn find_allowlisted_xray(data_dir: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let mut dirs = Vec::with_capacity(2);
    if let Some(d) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        dirs.push(d);
    }
    if !is_process_elevated() {
        let core_dir = data_dir.join("core");
        if core_dir.is_dir() { dirs.push(core_dir); }
    }
    for dir in &dirs {
        for name in DEFAULT_ALLOWED_BINARIES {
            let cand = dir.join(name);
            if cand.is_file() {
                let single = [dir.clone()];
                if let Ok(ok) = verify_executable_path(&cand, &single, DEFAULT_ALLOWED_BINARIES) {
                    return Some((ok, dirs));
                }
            }
        }
    }
    None
}

/// Returns the SHA3-512 digest of `exe_path`, reusing `cache` when canonical path, size, and ns mtime match.
pub(super) fn cached_xray_sha3(exe_path: &Path, cache: &mut Sha3Cache) -> Result<[u8; 64], String> {
    let canon = fs::canonicalize(exe_path)
        .map_err(|e| format!("failed to canonicalize xray binary: {e}"))?;
    let meta = fs::metadata(&canon).map_err(|e| format!("failed to stat xray binary: {e}"))?;
    if !meta.is_file() { return Err("xray binary path is not a regular file".to_string()); }
    let len = meta.len();
    let mtime_nanos = meta.modified().ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0u128, |d| d.as_nanos());
    if mtime_nanos != 0 {
        if let Some((ref p, c_len, c_mtime, digest)) = *cache {
            if p == &canon && c_len == len && c_mtime == mtime_nanos { return Ok(digest); }
        }
    }
    let digest = compute_file_sha3_512(&canon).map_err(|e| format!("failed to hash xray binary: {e}"))?;
    *cache = Some((canon, len, mtime_nanos, digest));
    Ok(digest)
}

/// Polls until `sup`'s HTTP and SOCKS5 loopback ports accept TCP connections or exits with error.
pub(super) fn wait_for_xray_ready(
    sup: &mut CoreSupervisor,
    http_port: u16,
    socks_port: u16,
) -> Result<(), String> {
    let http_addr = SocketAddr::from(([127, 0, 0, 1], http_port));
    let socks_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let (mut http_ok, mut socks_ok) = (false, false);
    let deadline = Instant::now() + XRAY_READY_TIMEOUT;
    while Instant::now() < deadline {
        if !sup.is_running() {
            let log = redact_log_tail(sup);
            return Err(if log.is_empty() {
                "xray завершился сразу после запуска (проверьте конфиг и порты)".to_string()
            } else { format!("xray завершился с ошибкой: {}", preview_text(&log, 240)) });
        }
        if !http_ok && TcpStream::connect_timeout(&http_addr, XRAY_PROBE_TIMEOUT).is_ok() {
            http_ok = true;
        }
        if !socks_ok && TcpStream::connect_timeout(&socks_addr, XRAY_PROBE_TIMEOUT).is_ok() {
            socks_ok = true;
        }
        if http_ok && socks_ok { return Ok(()); }
        std::thread::sleep(XRAY_POLL_INTERVAL);
    }
    let log = redact_log_tail(sup);
    Err(if log.is_empty() {
        format!("xray не открыл локальные порты 127.0.0.1:{http_port}/{socks_port} за 3с")
    } else { format!("xray не открыл 127.0.0.1:{http_port}/{socks_port}: {}", preview_text(&log, 240)) })
}

fn redact_log_tail(sup: &CoreSupervisor) -> String {
    let raw = sup.read_log_tail(400).unwrap_or_default();
    redact_sensitive_text(&redact_uris(&raw), &[])
}
