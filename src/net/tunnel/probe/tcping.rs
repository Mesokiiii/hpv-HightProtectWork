//! Single-target zero-byte TCPing latency probe.

use std::io::ErrorKind;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Result of a single zero-byte TCP handshake latency probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingResult {
    /// Probed remote socket address.
    pub addr: SocketAddr,
    /// `true` if the TCP 3-way handshake succeeded within the timeout.
    pub reachable: bool,
    /// Measured TCP connect round-trip time in microseconds (`None` on failure).
    pub rtt_us: Option<u64>,
    /// Failure classification when `reachable` is `false`.
    pub error_kind: Option<ErrorKind>,
}

impl PingResult {
    /// Returns the measured RTT in milliseconds as `f64`, if reachable.
    #[inline]
    pub fn rtt_ms(&self) -> Option<f64> {
        self.rtt_us.map(|us| (us as f64) / 1000.0)
    }

    /// Returns the measured RTT rounded up to whole milliseconds (minimum 1ms if >0us).
    #[inline]
    pub fn rtt_ms_ceil(&self) -> Option<u64> {
        self.rtt_us.map(|us| us.div_ceil(1000))
    }

    /// Returns `true` when the probe timed out.
    #[inline]
    pub fn is_timeout(&self) -> bool {
        self.error_kind == Some(ErrorKind::TimedOut)
    }
}

/// Performs a single zero-byte TCP connect latency probe against `addr`.
///
/// Uses `TcpStream::connect_timeout` timed with monotonic `Instant::now()`.
/// Zero application bytes are transmitted; the socket is shut down and dropped
/// immediately upon handshake completion.
const MAX_PROBE_TIMEOUT_MS: u64 = 60_000;

pub fn tcp_ping(addr: SocketAddr, timeout_ms: u64) -> PingResult {
    let timeout = Duration::from_millis(timeout_ms.clamp(1, MAX_PROBE_TIMEOUT_MS));
    let start = Instant::now();

    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            let elapsed_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            let _ = stream.shutdown(Shutdown::Both);
            drop(stream);
            PingResult {
                addr,
                reachable: true,
                rtt_us: Some(elapsed_us),
                error_kind: None,
            }
        }
        Err(err) => PingResult {
            addr,
            reachable: false,
            rtt_us: None,
            error_kind: Some(err.kind()),
        },
    }
}
