//! Live snapshot view model shared by the native Win32 GUI and CLI status output.

/// Canonical multi-assumption post-quantum cipher suite label.
pub const PQ_CIPHER_SUITE: &str = "X25519+ML-KEM-1024+XChaCha20Poly1305/AES-256-GCM";

/// High-level VPN engine lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnectionPhase {
    Disconnected = 0,
    Connecting = 1,
    Connected = 2,
    Reconnecting = 3,
    Error = 4,
}

impl ConnectionPhase {
    /// Converts a raw atomic discriminant back into `ConnectionPhase`.
    pub const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Connecting,
            2 => Self::Connected,
            3 => Self::Reconnecting,
            4 => Self::Error,
            _ => Self::Disconnected,
        }
    }

    /// Human-readable status label for UI banners and CLI output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "DISCONNECTED",
            Self::Connecting => "CONNECTING (PQ-KEM)",
            Self::Connected => "CONNECTED (PQ-HYBRID)",
            Self::Reconnecting => "RECONNECTING",
            Self::Error => "ERROR",
        }
    }
}

/// Immutable point-in-time snapshot rendered by the Win32 UI and CLI `--status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardState {
    pub phase: ConnectionPhase,
    pub active_profile: String,
    pub cipher_suite: &'static str,
    pub epoch: u64,
    pub rtt_ms: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub kill_switch_armed: bool,
    pub system_proxy_active: bool,
    pub profile_count: usize,
    pub last_message: String,
}

impl Default for DashboardState {
    fn default() -> Self {
        Self {
            phase: ConnectionPhase::Disconnected,
            active_profile: "none".to_string(),
            cipher_suite: PQ_CIPHER_SUITE,
            epoch: 0,
            rtt_ms: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            kill_switch_armed: false,
            system_proxy_active: false,
            profile_count: 0,
            last_message: "Engine idle; ready for PQ tunnel".to_string(),
        }
    }
}

impl DashboardState {
    /// Formats a compact single-line status banner for the Win32 header bar.
    pub fn banner_line(&self) -> String {
        format!(
            "{} | Profile: {} | Epoch: {} | RTT: {} ms",
            self.phase.as_str(),
            sanitize_ui_line(&self.active_profile),
            self.epoch,
            self.rtt_ms
        )
    }

    /// Formats a multi-line telemetry block for both CLI `--status` and GUI detail panel.
    pub fn format_multiline(&self) -> String {
        format!(
            concat!(
                "State        : {}\n",
                "Profile      : {} ({} stored)\n",
                "Cipher Suite : {}\n",
                "Key Epoch    : {}\n",
                "Latency RTT  : {} ms\n",
                "Traffic      : TX {} / RX {}\n",
                "Kill-Switch  : {} | System Proxy: {}\n",
                "Notice       : {}"
            ),
            self.phase.as_str(),
            sanitize_ui_line(&self.active_profile),
            self.profile_count,
            self.cipher_suite,
            self.epoch,
            self.rtt_ms,
            format_bytes(self.tx_bytes),
            format_bytes(self.rx_bytes),
            if self.kill_switch_armed { "ARMED" } else { "OFF" },
            if self.system_proxy_active { "ON" } else { "OFF" },
            sanitize_ui_line(&self.last_message),
        )
    }
}

/// Strips NUL, CR, and LF characters before sending untrusted text to Win32 `SetWindowTextW`.
pub(crate) fn sanitize_ui_line(s: &str) -> String {
    s.chars().filter(|&c| !matches!(c, '\0' | '\r' | '\n')).collect()
}

/// Formats a byte counter into human-readable IEC units without allocations beyond output.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.2} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}
