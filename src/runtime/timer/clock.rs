//! Monotonic low-overhead clock backed by `std::time::Instant`.

use std::time::Instant;

/// Monotonic clock anchored at creation time (`QueryPerformanceCounter` on Windows).
///
/// Immune to wall-clock adjustments and free of heap allocations or mutexes.
#[derive(Debug, Clone, Copy)]
pub struct MonotonicClock {
    epoch: Instant,
}

impl MonotonicClock {
    /// Creates a new monotonic clock anchored at the current instant.
    #[inline]
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }

    /// Returns elapsed whole milliseconds since clock creation.
    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Returns elapsed whole microseconds since clock creation.
    #[inline]
    pub fn now_us(&self) -> u64 {
        self.epoch.elapsed().as_micros() as u64
    }

    /// Returns elapsed nanoseconds since clock creation.
    #[inline]
    pub fn now_ns(&self) -> u128 {
        self.epoch.elapsed().as_nanos()
    }

    /// Returns saturating elapsed milliseconds since an earlier `start_ms` reading.
    #[inline]
    pub fn elapsed_since_ms(&self, start_ms: u64) -> u64 {
        self.now_ms().saturating_sub(start_ms)
    }
}

impl Default for MonotonicClock {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
