//! Crash-safe binary network state journal with SSE4.2-accelerated CRC32C verification.

use std::path::{Path, PathBuf};

use super::journal_io;
use crate::os::net::OsNetError;
use crate::storage::crc32c;

pub use super::journal_io::{is_pid_alive, journal_path, JOURNAL_FILE_NAME};

/// System proxy configuration was mutated and must be restored on recovery.
pub const FLAG_PROXY_MUTATED: u32 = 1 << 0;
/// Windows Filtering Platform (WFP) dynamic kill-switch was armed.
pub const FLAG_WFP_ARMED: u32 = 1 << 1;
/// Linux `nftables` kill-switch table (`new_hpw_ks`) was armed.
pub const FLAG_NFT_ARMED: u32 = 1 << 2;
/// OS routing table split-default or server bypass routes were mutated.
pub const FLAG_ROUTES_MUTATED: u32 = 1 << 3;
/// Virtual TUN interface was brought up by the daemon.
pub const FLAG_TUN_ACTIVE: u32 = 1 << 4;

const JOURNAL_MAGIC: [u8; 4] = *b"HPWJ";
const JOURNAL_VERSION: u16 = 1;
const HEADER_LEN: usize = 28;
const CRC_LEN: usize = 4;
const MIN_JOURNAL_BYTES: usize = HEADER_LEN + 8 + CRC_LEN;
const MAX_JOURNAL_BYTES: usize = 4096;
const BOOT_DRIFT_SECS: u64 = 120;

/// Crash-safe snapshot written BEFORE mutating OS network state and removed on clean disconnect.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetStateJournal {
    pub flags: u32,
    pub owner_pid: u32,
    pub boot_epoch_secs: u64,
    pub tun_ifname: String,
    pub server_ip: String,
    pub server_port: u16,
    pub orig_proxy_enabled: bool,
    pub orig_proxy_server: String,
    pub orig_proxy_bypass: String,
}

impl NetStateJournal {
    /// Serializes this journal with strict length checks (never silently truncating fields).
    pub fn try_encode(&self) -> Result<Vec<u8>, OsNetError> {
        let fields = [&self.tun_ifname, &self.server_ip, &self.orig_proxy_server, &self.orig_proxy_bypass];
        let mut total = MIN_JOURNAL_BYTES;
        for s in fields {
            if s.len() > u16::MAX as usize { return Err(OsNetError::InvalidInput("net_state.journal field exceeds u16::MAX bytes")); }
            total = total.checked_add(s.len()).filter(|&n| n <= MAX_JOURNAL_BYTES)
                .ok_or(OsNetError::InvalidInput("net_state.journal exceeds 4096 bytes"))?;
        }
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&JOURNAL_MAGIC);
        buf.extend_from_slice(&JOURNAL_VERSION.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&self.flags.to_le_bytes());
        buf.extend_from_slice(&self.owner_pid.to_le_bytes());
        buf.extend_from_slice(&self.boot_epoch_secs.to_le_bytes());
        buf.extend_from_slice(&self.server_port.to_le_bytes());
        buf.extend_from_slice(&[u8::from(self.orig_proxy_enabled), 0u8]);
        for s in fields { push_str(&mut buf, s)?; }
        buf.extend_from_slice(&crc32c(&buf).to_le_bytes());
        Ok(buf)
    }

    /// Serializes this journal into a deterministic LE binary frame with trailing CRC32C.
    pub fn encode(&self) -> Vec<u8> { self.try_encode().expect("NetStateJournal exceeds encoding bounds") }

    /// Decodes and validates magic, version, size bounds, CRC32C, and UTF-8 fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, OsNetError> {
        if bytes.len() < MIN_JOURNAL_BYTES { return Err(OsNetError::InvalidInput("truncated net_state.journal")); }
        if bytes.len() > MAX_JOURNAL_BYTES { return Err(OsNetError::InvalidInput("net_state.journal exceeds 4096 bytes")); }
        if bytes[0..4] != JOURNAL_MAGIC { return Err(OsNetError::InvalidInput("invalid net_state.journal magic")); }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != JOURNAL_VERSION {
            return Err(OsNetError::InvalidInput("unsupported net_state.journal version"));
        }
        let body = &bytes[..bytes.len() - CRC_LEN];
        let expected_crc = u32::from_le_bytes(bytes[body.len()..].try_into().unwrap());
        if crc32c(body) != expected_crc {
            return Err(OsNetError::InvalidInput("net_state.journal CRC32C mismatch"));
        }
        let orig_proxy_enabled = match body[26] {
            0 => false,
            1 => true,
            _ => return Err(OsNetError::InvalidInput("invalid journal proxy flag byte")),
        };
        let mut pos = HEADER_LEN;
        let tun_ifname = read_str(body, &mut pos)?;
        let server_ip = read_str(body, &mut pos)?;
        let orig_proxy_server = read_str(body, &mut pos)?;
        let orig_proxy_bypass = read_str(body, &mut pos)?;
        if pos != body.len() { return Err(OsNetError::InvalidInput("trailing bytes in net_state.journal")); }
        Ok(Self {
            flags: u32::from_le_bytes(body[8..12].try_into().unwrap()),
            owner_pid: u32::from_le_bytes(body[12..16].try_into().unwrap()),
            boot_epoch_secs: u64::from_le_bytes(body[16..24].try_into().unwrap()),
            server_port: u16::from_le_bytes(body[24..26].try_into().unwrap()),
            orig_proxy_enabled, tun_ifname, server_ip, orig_proxy_server, orig_proxy_bypass,
        })
    }

    /// Atomically persists this journal (`tmp` + `sync_all` + `rename`), enforcing `<= 4096 B`.
    pub fn save_atomic(&self, data_dir: &Path) -> Result<PathBuf, OsNetError> {
        journal_io::write_atomic(data_dir, &self.try_encode()?)
    }
    /// Loads and verifies `net_state.journal` from `data_dir`, returning `Ok(None)` if absent.
    pub fn load(data_dir: &Path) -> Result<Option<Self>, OsNetError> {
        journal_io::read_file(data_dir)?.map(|b| Self::decode(&b)).transpose()
    }
    /// Idempotently removes `net_state.journal` from `data_dir`.
    pub fn remove(data_dir: &Path) -> Result<(), OsNetError> { journal_io::remove_file(data_dir) }
    /// Returns `true` if the owning PID exited or the host rebooted since recording this journal.
    #[inline]
    pub fn is_orphaned(&self, current_boot_epoch_secs: u64) -> bool {
        !is_pid_alive(self.owner_pid) || self.boot_epoch_secs.abs_diff(current_boot_epoch_secs) > BOOT_DRIFT_SECS
    }
}

fn push_str(buf: &mut Vec<u8>, s: &str) -> Result<(), OsNetError> {
    let len = u16::try_from(s.len()).map_err(|_| OsNetError::InvalidInput("net_state.journal field exceeds u16::MAX bytes"))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_str(body: &[u8], pos: &mut usize) -> Result<String, OsNetError> {
    let len_end = pos.checked_add(2).filter(|&e| e <= body.len())
        .ok_or(OsNetError::InvalidInput("truncated journal string length"))?;
    let len = u16::from_le_bytes([body[*pos], body[*pos + 1]]) as usize;
    let str_end = len_end.checked_add(len).filter(|&e| e <= body.len())
        .ok_or(OsNetError::InvalidInput("truncated journal string payload"))?;
    let s = core::str::from_utf8(&body[len_end..str_end])
        .map_err(|_| OsNetError::InvalidInput("invalid UTF-8 in net_state.journal"))?;
    *pos = str_end;
    Ok(s.to_owned())
}
