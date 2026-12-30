//! Application settings persistence — strictly zero telemetry, zero Sentry.

use crate::storage::format::codec::{put_bool, put_str, put_u16, put_u64};
use crate::storage::format::reader::Reader;
use crate::storage::StorageError;

/// Binary schema version for [`AppSettings`] payloads.
const SETTINGS_VERSION: u8 = 1;

/// Maximum allowed length for a custom subscription User-Agent string.
const MAX_UA_LEN: usize = 256;

/// Persistent application settings stored in the verified WAL.
///
/// By design, telemetry, crash auto-upload, and analytics fields do not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettings {
    /// Route system traffic through the Wintun virtual adapter.
    pub tun_mode: bool,
    /// Block non-tunnel egress via the OS kill switch when active.
    pub kill_switch: bool,
    /// Enable client-side DPI bypass (SNI split / TLS fragmentation).
    pub dpi_bypass: bool,
    /// Loopback SOCKS5 inbound port (`127.0.0.1`).
    pub socks_port: u16,
    /// Loopback HTTP CONNECT inbound port (`127.0.0.1`).
    pub http_port: u16,
    /// Packet count threshold for automatic PQ session rekeying.
    pub pq_rekey_packets: u64,
    /// User-Agent header sent on subscription fetches (no hardware IDs).
    pub custom_sub_ua: String,
    /// Check for cryptographically signed core updates.
    pub auto_update_core: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            tun_mode: false,
            kill_switch: false,
            dpi_bypass: true,
            socks_port: 10808,
            http_port: 10809,
            pq_rekey_packets: 65_536,
            custom_sub_ua: String::from("Happ/4.8.11"),
            auto_update_core: false,
        }
    }
}

impl AppSettings {
    /// Validates semantic invariants before persisting or applying settings.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.socks_port == 0 || self.http_port == 0 {
            return Err(StorageError::InvalidFormat("inbound port must be non-zero"));
        }
        if self.socks_port == self.http_port {
            return Err(StorageError::InvalidFormat(
                "socks_port and http_port must differ",
            ));
        }
        if self.pq_rekey_packets == 0 {
            return Err(StorageError::InvalidFormat(
                "pq_rekey_packets must be non-zero",
            ));
        }
        if self.custom_sub_ua.len() > MAX_UA_LEN
            || self.custom_sub_ua.bytes().any(|b| b < 0x20 || b >= 0x7F)
        {
            return Err(StorageError::InvalidFormat(
                "custom_sub_ua invalid length or non-ASCII/control character",
            ));
        }
        Ok(())
    }

    /// Encodes settings into a compact little-endian binary payload.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        self.validate()?;
        let mut out = Vec::with_capacity(32 + self.custom_sub_ua.len());
        out.push(SETTINGS_VERSION);
        let flags = u8::from(self.tun_mode)
            | (u8::from(self.kill_switch) << 1)
            | (u8::from(self.dpi_bypass) << 2)
            | (u8::from(self.auto_update_core) << 3);
        out.push(flags);
        put_u16(&mut out, self.socks_port);
        put_u16(&mut out, self.http_port);
        put_u64(&mut out, self.pq_rekey_packets);
        put_str(&mut out, &self.custom_sub_ua);
        // Reserved explicit false marker asserting telemetry stays disabled.
        put_bool(&mut out, false);
        Ok(out)
    }

    /// Decodes settings from a compact binary payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        let mut r = Reader::new(bytes);
        let version = r.get_u8()?;
        if version != SETTINGS_VERSION {
            return Err(StorageError::InvalidFormat("unsupported settings version"));
        }
        let flags = r.get_u8()?;
        if (flags & !0x0F) != 0 {
            return Err(StorageError::InvalidFormat("unknown settings flag bits"));
        }
        let socks_port = r.get_u16()?;
        let http_port = r.get_u16()?;
        let pq_rekey_packets = r.get_u64()?;
        let custom_sub_ua = r.get_str()?;
        let reserved = r.get_bool()?;
        if reserved || r.remaining() != 0 {
            return Err(StorageError::InvalidFormat("trailing or reserved settings data"));
        }
        let settings = Self {
            tun_mode: (flags & 0x01) != 0,
            kill_switch: (flags & 0x02) != 0,
            dpi_bypass: (flags & 0x04) != 0,
            auto_update_core: (flags & 0x08) != 0,
            socks_port,
            http_port,
            pq_rekey_packets,
            custom_sub_ua,
        };
        settings.validate()?;
        Ok(settings)
    }
}
