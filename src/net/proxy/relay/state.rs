//! Cache-line aligned lock-free shared routing and telemetry state.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Bound loopback/LAN ports exposed by [`super::LocalProxyRelay`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayPorts {
    pub http_port: u16,
    pub socks_port: u16,
}

/// Point-in-time telemetry snapshot from [`super::LocalProxyRelay`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub generation: u64,
    pub active_conns: usize,
    pub total_conns: u64,
    pub failed_dials: u64,
    pub rejected_conns: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

/// Lock-free shared state with 64-byte cache-line isolation between
/// read-mostly routing targets and write-hot counters.
#[repr(C, align(64))]
pub(super) struct RelayShared {
    targets: AtomicU32,
    running: AtomicBool,
    generation: AtomicU64,
    _pad_ctrl: [u8; 48],
    active_conns: AtomicUsize,
    total_conns: AtomicU64,
    failed_dials: AtomicU64,
    rejected_conns: AtomicU64,
    _pad_conns: [u8; 32],
    bytes_tx: AtomicU64,
    _pad_tx: [u8; 56],
    bytes_rx: AtomicU64,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(core::mem::size_of::<RelayShared>() == 256);

#[inline(always)]
fn pack_targets(http: u16, socks: u16) -> u32 {
    u32::from(http) | (u32::from(socks) << 16)
}

impl RelayShared {
    pub(super) fn new(http_target: u16, socks_target: u16) -> Self {
        Self {
            targets: AtomicU32::new(pack_targets(http_target, socks_target)),
            running: AtomicBool::new(true),
            generation: AtomicU64::new(0),
            _pad_ctrl: [0u8; 48],
            active_conns: AtomicUsize::new(0),
            total_conns: AtomicU64::new(0),
            failed_dials: AtomicU64::new(0),
            rejected_conns: AtomicU64::new(0),
            _pad_conns: [0u8; 32],
            bytes_tx: AtomicU64::new(0),
            _pad_tx: [0u8; 56],
            bytes_rx: AtomicU64::new(0),
        }
    }

    /// Atomically publish new upstream ports in one store and advance generation.
    pub(super) fn swap_targets(&self, http: u16, socks: u16) -> u64 {
        self.targets.store(pack_targets(http, socks), Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline(always)]
    pub(super) fn target_http(&self) -> u16 {
        (self.targets.load(Ordering::Acquire) & 0xFFFF) as u16
    }

    #[inline(always)]
    pub(super) fn target_socks(&self) -> u16 {
        (self.targets.load(Ordering::Acquire) >> 16) as u16
    }

    #[inline(always)]
    pub(super) fn is_running(&self) -> bool { self.running.load(Ordering::Acquire) }

    #[inline(always)]
    pub(super) fn mark_stopped(&self) { self.running.store(false, Ordering::Release); }

    #[inline(always)]
    pub(super) fn try_acquire_conn(&self, limit: usize) -> bool {
        let mut cur = self.active_conns.load(Ordering::Relaxed);
        while cur < limit {
            match self.active_conns.compare_exchange_weak(
                cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.total_conns.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
        false
    }

    #[inline(always)]
    pub(super) fn release_conn(&self) { self.active_conns.fetch_sub(1, Ordering::AcqRel); }

    #[inline(always)]
    pub(super) fn inc_failed_dial(&self) { self.failed_dials.fetch_add(1, Ordering::Relaxed); }

    #[inline(always)]
    pub(super) fn inc_rejected_conn(&self) { self.rejected_conns.fetch_add(1, Ordering::Relaxed); }

    #[inline(always)]
    pub(super) fn add_tx(&self, bytes: u64) { self.bytes_tx.fetch_add(bytes, Ordering::Relaxed); }

    #[inline(always)]
    pub(super) fn add_rx(&self, bytes: u64) { self.bytes_rx.fetch_add(bytes, Ordering::Relaxed); }

    pub(super) fn snapshot(&self) -> RelayStats {
        RelayStats {
            generation: self.generation.load(Ordering::Acquire),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            failed_dials: self.failed_dials.load(Ordering::Relaxed),
            rejected_conns: self.rejected_conns.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }
}
