//! Lightweight deterministic and CSPRNG-seeded microsecond timing jitter calculator.
//!
//! Adds bounded microsecond pacing noise to outbound packet transmission to disrupt
//! inter-arrival timing side-channels and AI flow fingerprinting without stalling throughput.

use core::time::Duration;

/// Microsecond jitter budget bounds `[min_us, max_us]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JitterConfig {
    /// Minimum pacing delay in microseconds.
    pub min_us: u32,
    /// Maximum pacing delay in microseconds (inclusive).
    pub max_us: u32,
}

impl JitterConfig {
    /// Balanced default budget: 0..=750 microseconds (sub-millisecond latency impact).
    pub const DEFAULT: Self = Self {
        min_us: 0,
        max_us: 750,
    };

    /// Creates a normalized jitter config, swapping bounds if `min_us > max_us`.
    #[inline]
    pub const fn new(min_us: u32, max_us: u32) -> Self {
        if min_us <= max_us {
            Self { min_us, max_us }
        } else {
            Self {
                min_us: max_us,
                max_us: min_us,
            }
        }
    }
}

/// Maps an unbiased 64-bit random word into `[min_us, max_us]` using Lemire's
/// divisionless 128-bit fixed-point multiply (O(1), branchless, zero modulo bias).
#[inline]
pub const fn compute_jitter_us(entropy_word: u64, min_us: u32, max_us: u32) -> u32 {
    let lo = if min_us <= max_us { min_us } else { max_us };
    let hi = if min_us <= max_us { max_us } else { min_us };
    let span = (hi as u64) - (lo as u64) + 1;
    let offset = (((entropy_word as u128) * (span as u128)) >> 64) as u32;
    lo.wrapping_add(offset)
}

/// Fast, zero-allocation deterministic timing-jitter generator (SplitMix64 core).
///
/// Seed from session-derived secret bytes or OS CSPRNG entropy via `from_seed` / `from_os`.
#[derive(Debug, Clone)]
pub struct JitterGenerator {
    state: u64,
    config: JitterConfig,
}

impl JitterGenerator {
    /// Initializes a deterministic generator from an 8-byte seed and jitter budget.
    #[inline]
    pub const fn from_seed(seed: [u8; 8], config: JitterConfig) -> Self {
        let s = u64::from_le_bytes(seed);
        Self {
            state: s ^ 0x9E37_79B9_7F4A_7C15,
            config,
        }
    }

    /// Initializes directly from a 64-bit integer seed.
    #[inline]
    pub const fn from_u64(seed: u64, config: JitterConfig) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
            config,
        }
    }

    /// Returns the active microsecond jitter configuration.
    #[inline]
    pub const fn config(&self) -> JitterConfig {
        self.config
    }

    /// Updates the jitter microsecond bounds.
    #[inline]
    pub fn set_config(&mut self, config: JitterConfig) {
        self.config = config;
    }

    /// Advances internal state using SplitMix64 avalanche and returns a 64-bit word.
    #[inline]
    fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Computes the next bounded timing jitter in microseconds.
    #[inline]
    pub fn next_delay_us(&mut self) -> u32 {
        let word = self.next_word();
        compute_jitter_us(word, self.config.min_us, self.config.max_us)
    }

    /// Computes the next bounded timing jitter as a [`Duration`].
    #[inline]
    pub fn next_delay(&mut self) -> Duration {
        Duration::from_micros(self.next_delay_us() as u64)
    }

    /// Computes a single jitter value directly from caller-supplied CSPRNG bytes.
    #[inline]
    pub const fn from_csprng_bytes(entropy: &[u8; 8], config: JitterConfig) -> u32 {
        compute_jitter_us(u64::from_le_bytes(*entropy), config.min_us, config.max_us)
    }
}
