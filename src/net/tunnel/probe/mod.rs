//! Built-in pure-Rust parallel TCPing latency prober.
//!
//! Replaces external `happ-tcping.exe` with zero-byte TCP handshake probing,
//! monotonic microsecond timing, and bounded-concurrency batch statistics.

pub mod latency;
pub mod tcping;

pub use latency::{compute_stats, ping_batch, PingStats};
pub use tcping::{tcp_ping, PingResult};
