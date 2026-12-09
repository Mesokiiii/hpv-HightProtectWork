//! Configuration policy for pure-Rust TLS ClientHello DPI fragmentation.

/// Maximum payload length of a single TLS record (RFC 8446 §5.1).
pub const TLS_MAX_RECORD_PAYLOAD: usize = 16_384;

/// Policy governing TLS ClientHello multi-record DPI fragmentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentPolicy {
    /// Optional fixed split offset within the TLS handshake payload (`0` = disabled).
    pub split_pos: usize,
    /// When `true`, inserts a mandatory record split right through the SNI hostname.
    pub split_at_sni: bool,
    /// Minimum chunk payload size (bytes) when subdividing segments (`>= 1`).
    pub chunk_min: usize,
    /// Maximum chunk payload size (bytes); `0` disables extra subdivision.
    pub chunk_max: usize,
    /// Inter-fragment pacing delay in microseconds (`0` = immediate flush).
    pub delay_us: u32,
}

impl Default for FragmentPolicy {
    fn default() -> Self {
        Self {
            split_pos: 2,
            split_at_sni: true,
            chunk_min: 16,
            chunk_max: 64,
            delay_us: 0,
        }
    }
}
