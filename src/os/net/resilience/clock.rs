//! Kernel-level dual-clock sleep and hibernation detector.
//!
//! Compares sleep-inclusive ("biased") vs awake-only ("unbiased") monotonic clocks to detect
//! Modern Standby (S0ix) and Hibernation resumes even when OS power broadcasts are skipped.

use std::time::{SystemTime, UNIX_EPOCH};

/// Default minimum sleep/hibernation gap (ms) required to emit a [`WakeEvent`].
pub const DEFAULT_SLEEP_THRESHOLD_MS: u64 = 1_500;

/// Snapshot of biased (sleep-inclusive) and unbiased (awake-only) clocks in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample { pub biased_ns: u64, pub unbiased_ns: u64 }

/// Detected OS suspend, Modern Standby (S0ix), or hibernation wake event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeEvent { pub sleep_duration_ms: u64, pub biased_delta_ms: u64, pub unbiased_delta_ms: u64 }

/// Stateful detector identifying OS suspend/resume jumps from dual-clock deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SleepDetector { last: ClockSample, threshold_ms: u64 }

impl SleepDetector {
    /// Creates a detector seeded from the live OS dual clock.
    pub fn new(threshold_ms: u64) -> Self { Self::with_initial(read_dual_clock(), threshold_ms) }

    /// Creates a deterministic detector seeded with an explicit initial [`ClockSample`].
    #[inline]
    pub const fn with_initial(initial: ClockSample, threshold_ms: u64) -> Self {
        Self { last: initial, threshold_ms }
    }

    #[inline] pub const fn threshold_ms(&self) -> u64 { self.threshold_ms }
    #[inline] pub const fn last_sample(&self) -> ClockSample { self.last }

    /// Evaluates `sample`, updates state, and emits [`WakeEvent`] if `sleep_ms >= threshold_ms`.
    pub fn poll_sample(&mut self, sample: ClockSample) -> Option<WakeEvent> {
        let d_biased = sample.biased_ns.saturating_sub(self.last.biased_ns);
        let d_unbiased = sample.unbiased_ns.saturating_sub(self.last.unbiased_ns);
        let sleep_ms = d_biased.saturating_sub(d_unbiased) / 1_000_000;
        self.last = sample;
        (sleep_ms >= self.threshold_ms).then_some(WakeEvent {
            sleep_duration_ms: sleep_ms,
            biased_delta_ms: d_biased / 1_000_000,
            unbiased_delta_ms: d_unbiased / 1_000_000,
        })
    }

    /// Samples the live OS dual clock and checks for a suspend/resume jump.
    #[inline]
    pub fn poll(&mut self) -> Option<WakeEvent> { self.poll_sample(read_dual_clock()) }
}

impl Default for SleepDetector {
    fn default() -> Self { Self::new(DEFAULT_SLEEP_THRESHOLD_MS) }
}
/// Approximate Unix epoch (seconds) of the current OS boot, quantized to a 16-second bucket.
pub fn current_boot_epoch_secs() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let biased_secs = read_dual_clock().biased_ns / 1_000_000_000;
    now.saturating_sub(biased_secs).saturating_add(8) & !15u64
}
/// Reads the OS biased and unbiased monotonic clocks in nanoseconds.
pub fn read_dual_clock() -> ClockSample { platform::read_dual_clock_impl() }

#[cfg(windows)]
mod platform {
    use core::mem;
    use std::sync::OnceLock;
    use super::ClockSample;
    use crate::os::win32::ffi::kernel32::{GetModuleHandleW, GetProcAddress, GetTickCount64};
    use crate::os::win32::ffi::types::{to_wide_null, BOOL, HMODULE};

    type BiasedFn = unsafe extern "system" fn(*mut u64);
    type UnbiasedFn = unsafe extern "system" fn(*mut u64) -> BOOL;
    struct Api { biased: Option<BiasedFn>, unbiased: Option<UnbiasedFn> }
    static API: OnceLock<Api> = OnceLock::new();

    unsafe fn sym<T: Copy>(a: HMODULE, b: HMODULE, name: &'static [u8]) -> Option<T> {
        for m in [a, b] {
            if !m.is_null() {
                let p = GetProcAddress(m, name.as_ptr());
                if !p.is_null() { return Some(mem::transmute_copy(&p)); }
            }
        }
        None
    }

    fn resolve() -> &'static Api {
        API.get_or_init(|| {
            let (k32_w, kb_w) = (to_wide_null("kernel32.dll"), to_wide_null("kernelbase.dll"));
            // SAFETY: Both system DLLs are already mapped in every Win32 process; zero extra loads.
            unsafe {
                let (k32, kb) = (GetModuleHandleW(k32_w.as_ptr()), GetModuleHandleW(kb_w.as_ptr()));
                Api {
                    biased: sym(k32, kb, b"QueryInterruptTime\0"),
                    unbiased: sym(k32, kb, b"QueryUnbiasedInterruptTime\0"),
                }
            }
        })
    }
    pub(super) fn read_dual_clock_impl() -> ClockSample {
        let (a, mut b, mut u) = (resolve(), 0u64, 0u64);
        // SAFETY: Valid `u64` out-ptrs; reads `KUSER_SHARED_DATA` directly (~2 ns, zero syscalls).
        let biased_ns = match a.biased {
            Some(f) => { unsafe { f(&mut b) }; b.saturating_mul(100) }
            None => unsafe { GetTickCount64() }.saturating_mul(1_000_000),
        };
        let unbiased_ns = if let Some(f) = a.unbiased {
            if unsafe { f(&mut u) } != 0 { u.saturating_mul(100) } else { biased_ns }
        } else { biased_ns };
        ClockSample { biased_ns, unbiased_ns }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use core::ffi::c_long;
    use super::ClockSample;
    #[repr(C)]
    struct Timespec { tv_sec: i64, tv_nsec: c_long }
    extern "C" { fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32; }
    fn read_ns(clk_id: i32) -> Option<u64> {
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid writable `struct timespec` for POSIX `clock_gettime`.
        if unsafe { clock_gettime(clk_id, &mut ts) } != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 { return None; }
        Some((ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64))
    }
    pub(super) fn read_dual_clock_impl() -> ClockSample {
        match (read_ns(7 /* CLOCK_BOOTTIME */), read_ns(1 /* CLOCK_MONOTONIC */)) {
            (Some(b), Some(u)) => ClockSample { biased_ns: b, unbiased_ns: u },
            (Some(b), None) => ClockSample { biased_ns: b, unbiased_ns: b },
            (None, Some(u)) => ClockSample { biased_ns: u, unbiased_ns: u },
            (None, None) => ClockSample { biased_ns: 0, unbiased_ns: 0 },
        }
    }
}
#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use std::sync::OnceLock;
    use std::time::Instant;
    use super::ClockSample;
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    pub(super) fn read_dual_clock_impl() -> ClockSample {
        let ns = ORIGIN.get_or_init(Instant::now).elapsed().as_nanos().min(u64::MAX as u128) as u64;
        ClockSample { biased_ns: ns, unbiased_ns: ns }
    }
}
