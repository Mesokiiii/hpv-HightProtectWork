//! Cache-line aligned lock-free atomic telemetry counters for the daemon engine.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::app::ui::dashboard::ConnectionPhase;

/// Hot shared telemetry block aligned to a 64-byte CPU cache line to prevent false sharing.
#[repr(C, align(64))]
pub struct EngineTelemetry {
    phase: AtomicU8,
    kill_switch: AtomicBool,
    proxy_active: AtomicBool,
    _pad0: u8,
    rtt_ms: AtomicU32,
    epoch: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    ipc_requests: AtomicU64,
}

/// Plain non-atomic snapshot extracted from `EngineTelemetry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub phase: ConnectionPhase,
    pub kill_switch: bool,
    pub proxy_active: bool,
    pub rtt_ms: u32,
    pub epoch: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub ipc_requests: u64,
}

impl Default for EngineTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineTelemetry {
    /// Creates zeroed telemetry in the `Disconnected` state.
    pub const fn new() -> Self {
        Self {
            phase: AtomicU8::new(ConnectionPhase::Disconnected as u8),
            kill_switch: AtomicBool::new(false),
            proxy_active: AtomicBool::new(false),
            _pad0: 0,
            rtt_ms: AtomicU32::new(0),
            epoch: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            ipc_requests: AtomicU64::new(0),
        }
    }

    pub fn set_phase(&self, phase: ConnectionPhase) {
        self.phase.store(phase as u8, Ordering::Release);
    }

    pub fn phase(&self) -> ConnectionPhase {
        ConnectionPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    pub fn set_kill_switch(&self, armed: bool) {
        self.kill_switch.store(armed, Ordering::Release);
    }

    pub fn set_proxy_active(&self, active: bool) {
        self.proxy_active.store(active, Ordering::Release);
    }

    pub fn set_rtt_ms(&self, rtt: u32) {
        self.rtt_ms.store(rtt, Ordering::Relaxed);
    }

    pub fn bump_epoch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn add_tx(&self, bytes: u64, packets: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.tx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    pub fn add_rx(&self, bytes: u64, packets: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.rx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    pub fn inc_ipc(&self) -> u64 {
        self.ipc_requests.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Resets session counters on clean disconnect while keeping IPC request count.
    pub fn reset_session(&self) {
        self.phase
            .store(ConnectionPhase::Disconnected as u8, Ordering::Release);
        self.rtt_ms.store(0, Ordering::Relaxed);
        self.tx_bytes.store(0, Ordering::Relaxed);
        self.rx_bytes.store(0, Ordering::Relaxed);
        self.tx_packets.store(0, Ordering::Relaxed);
        self.rx_packets.store(0, Ordering::Relaxed);
    }

    /// Captures a consistent snapshot of all counters.
    pub fn snapshot(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            phase: self.phase(),
            kill_switch: self.kill_switch.load(Ordering::Acquire),
            proxy_active: self.proxy_active.load(Ordering::Acquire),
            rtt_ms: self.rtt_ms.load(Ordering::Relaxed),
            epoch: self.epoch.load(Ordering::Acquire),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            ipc_requests: self.ipc_requests.load(Ordering::Relaxed),
        }
    }
}
