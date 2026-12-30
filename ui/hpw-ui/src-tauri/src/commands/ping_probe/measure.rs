//! HTTP proxy RTT measurement and SSRF-guarded parallel TCP fallback ping workers.

use core::sync::atomic::{AtomicUsize, Ordering};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use new_hpw::net::tunnel::probe::tcp_ping;
use new_hpw::protocol::sub::ssrf_guard::is_public_ip;
use new_hpw::protocol::ServerProfile;

use super::url::parse_http_status;

const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const PROBE_IO_TIMEOUT: Duration = Duration::from_millis(4000);
const TCP_FALLBACK_TIMEOUT_MS: u64 = 1500;

pub(super) fn measure_http_proxy_delay(local_http_port: u16, req_bytes: &[u8]) -> Option<u32> {
    let addr = SocketAddr::from(([127, 0, 0, 1], local_http_port));
    let mut stream = TcpStream::connect_timeout(&addr, PROBE_CONNECT_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(PROBE_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_IO_TIMEOUT));

    let start = Instant::now();
    stream.write_all(req_bytes).ok()?;

    let mut buf = [0u8; 256];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = stream.read(&mut buf[filled..]).ok()?;
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].windows(2).any(|w| w == b"\r\n") {
            break;
        }
    }
    let elapsed_ms = start.elapsed().as_millis();
    let status = parse_http_status(&buf[..filled])?;
    if (200..=399).contains(&status) {
        Some((elapsed_ms.max(1)).min(u32::MAX as u128) as u32)
    } else {
        None
    }
}

pub(super) fn run_tcp_fallback(
    targets: &[&ServerProfile],
    indices: &[usize],
    rtts: &mut [Option<u32>],
) {
    let cursor = AtomicUsize::new(0);
    let workers = indices.len().min(8).max(1);
    let buckets = std::thread::scope(|s| {
        let hs: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let k = cursor.fetch_add(1, Ordering::Relaxed);
                        if k >= indices.len() {
                            break;
                        }
                        let i = indices[k];
                        let p = targets[i];
                        let ms = resolve_public_addr(&p.host, p.port)
                            .and_then(|addr| tcp_ping(addr, TCP_FALLBACK_TIMEOUT_MS).rtt_ms_ceil())
                            .map(|v| v.min(u32::MAX as u64) as u32);
                        local.push((i, ms));
                    }
                    local
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect::<Vec<_>>()
    });
    for b in buckets {
        for (i, ms) in b {
            rtts[i] = ms;
        }
    }
}

fn resolve_public_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let mut addrs = (host, port).to_socket_addrs().ok()?;
    let first = addrs.next()?;
    if !is_public_ip(first.ip()) {
        return None;
    }
    if addrs.any(|a| !is_public_ip(a.ip())) {
        return None;
    }
    Some(first)
}
