//! Companion V2 application settings (`kind::SETTINGS_V2 = 11`) preserving 100% V1 WAL compat.

use crate::protocol::sub::ssrf_guard::validate_public_https_url;
use crate::storage::format::codec::{put_str, put_u16};
use crate::storage::format::reader::Reader;
use crate::storage::StorageError;

const SETTINGS_V2_VERSION: u8 = 1;
const MAX_UA_LEN: usize = 256;
const MAX_DNS_LEN: usize = 2048;
const MAX_DPI_FIELD_LEN: usize = 32;
const DEFAULT_DNS_SERVERS: &str = "https://1.1.1.1/dns-query\nhttps://dns.google/dns-query";

/// Extended routing, DNS, DPI, mux, and core logging settings persisted under `kind::SETTINGS_V2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSettingsV2 {
    pub routing_preset: String,
    pub lan_direct: bool,
    pub provider_routing: bool,
    pub ipv6: bool,
    pub dns_servers: String,
    pub dns_mode: String,
    pub mtu: u16,
    pub allow_lan: bool,
    pub log_level: String,
    pub dpi_frag_packets: String,
    pub dpi_frag_length: String,
    pub dpi_frag_interval: String,
    pub dpi_noise: bool,
    pub mux: bool,
    pub mux_concurrency: u16,
    pub custom_sub_ua: String,
    /// `true` iff this V2 record was persisted/replayed from `profiles.wal` (not synthesized defaults).
    pub v2_persisted: bool,
}

impl Default for AppSettingsV2 {
    fn default() -> Self {
        Self {
            routing_preset: "ru-direct".into(), lan_direct: true, provider_routing: true,
            ipv6: false, dns_servers: DEFAULT_DNS_SERVERS.into(), dns_mode: "ipv4".into(),
            mtu: 1500, allow_lan: false, log_level: "warning".into(),
            dpi_frag_packets: "tlshello".into(), dpi_frag_length: "100-200".into(),
            dpi_frag_interval: "10-20".into(), dpi_noise: false, mux: false,
            mux_concurrency: 8, custom_sub_ua: "Happ/4.8.11".into(), v2_persisted: false,
        }
    }
}

impl AppSettingsV2 {
    /// Strictly validates routing presets, DNS servers, MTU, loglevel, DPI params, mux, and UA.
    pub fn validate(&self) -> Result<(), StorageError> {
        if !matches!(self.routing_preset.as_str(), "all" | "ru-direct" | "blocked") { return Err(StorageError::InvalidFormat("routing_preset must be all|ru-direct|blocked")); }
        if !matches!(self.dns_mode.as_str(), "ipv4" | "ipv6" | "both") { return Err(StorageError::InvalidFormat("dns_mode must be ipv4|ipv6|both")); }
        if !(1280..=9000).contains(&self.mtu) { return Err(StorageError::InvalidFormat("mtu must be in 1280..=9000")); }
        if !matches!(self.log_level.as_str(), "none" | "error" | "warning" | "info" | "debug") { return Err(StorageError::InvalidFormat("log_level must be none|error|warning|info|debug")); }
        if !(1..=128).contains(&self.mux_concurrency) { return Err(StorageError::InvalidFormat("mux_concurrency must be in 1..=128")); }
        if self.custom_sub_ua.len() > MAX_UA_LEN || self.custom_sub_ua.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(StorageError::InvalidFormat("custom_sub_ua invalid length or control char"));
        }
        validate_dns_servers(&self.dns_servers)?;
        validate_dpi_token(&self.dpi_frag_packets, false)?;
        validate_dpi_token(&self.dpi_frag_length, true)?;
        validate_dpi_token(&self.dpi_frag_interval, true)
    }

    /// Encodes `AppSettingsV2` into a compact verified little-endian WAL payload.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        self.validate()?;
        let mut out = Vec::with_capacity(128 + self.dns_servers.len() + self.custom_sub_ua.len());
        out.push(SETTINGS_V2_VERSION);
        let flags = u8::from(self.lan_direct)
            | (u8::from(self.provider_routing) << 1)
            | (u8::from(self.ipv6) << 2)
            | (u8::from(self.allow_lan) << 3)
            | (u8::from(self.dpi_noise) << 4)
            | (u8::from(self.mux) << 5);
        out.push(flags);
        put_u16(&mut out, self.mtu);
        put_u16(&mut out, self.mux_concurrency);
        for s in [
            &self.routing_preset, &self.dns_servers, &self.dns_mode, &self.log_level,
            &self.dpi_frag_packets, &self.dpi_frag_length, &self.dpi_frag_interval, &self.custom_sub_ua,
        ] {
            put_str(&mut out, s);
        }
        Ok(out)
    }

    /// Decodes and validates `AppSettingsV2` from a `kind::SETTINGS_V2` binary payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        let mut r = Reader::new(bytes);
        if r.get_u8()? != SETTINGS_V2_VERSION {
            return Err(StorageError::InvalidFormat("unsupported settings_v2 version"));
        }
        let flags = r.get_u8()?;
        if (flags & !0x3F) != 0 {
            return Err(StorageError::InvalidFormat("unknown settings_v2 flag bits"));
        }
        let (mtu, mux_concurrency) = (r.get_u16()?, r.get_u16()?);
        let s = Self {
            routing_preset: r.get_str()?, dns_servers: r.get_str()?, dns_mode: r.get_str()?,
            log_level: r.get_str()?, dpi_frag_packets: r.get_str()?, dpi_frag_length: r.get_str()?,
            dpi_frag_interval: r.get_str()?, custom_sub_ua: r.get_str()?,
            lan_direct: (flags & 0x01) != 0, provider_routing: (flags & 0x02) != 0,
            ipv6: (flags & 0x04) != 0, allow_lan: (flags & 0x08) != 0,
            dpi_noise: (flags & 0x10) != 0, mux: (flags & 0x20) != 0,
            mtu, mux_concurrency, v2_persisted: false,
        };
        if r.remaining() != 0 {
            return Err(StorageError::InvalidFormat("trailing settings_v2 bytes"));
        }
        s.validate()?;
        Ok(s)
    }
}

fn validate_dns_servers(raw: &str) -> Result<(), StorageError> {
    if raw.len() > MAX_DNS_LEN { return Err(StorageError::InvalidFormat("dns_servers exceeds 2048 B")); }
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let b = line.as_bytes();
        if b.len() > 256 || b.iter().any(|&c| c <= 0x20 || c >= 0x7F || matches!(c, b'"' | b'\'' | b'\\')) {
            return Err(StorageError::InvalidFormat("invalid dns server entry"));
        }
        if b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://") {
            return Err(StorageError::InvalidFormat("plaintext http:// DoH forbidden"));
        }
        if b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://") {
            validate_public_https_url(line).map_err(|_| StorageError::InvalidFormat("unsafe DoH URL"))?;
        } else if b.len() >= 14 && b[..14].eq_ignore_ascii_case(b"https+local://") {
            validate_public_https_url(&format!("https://{}", &line[14..]))
                .map_err(|_| StorageError::InvalidFormat("unsafe https+local DoH URL"))?;
        }
    }
    Ok(())
}

fn validate_dpi_token(s: &str, range_only: bool) -> Result<(), StorageError> {
    let ok = s.len() <= MAX_DPI_FIELD_LEN && if range_only {
        s.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    } else {
        s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b',' | b'_'))
    };
    if !ok { return Err(StorageError::InvalidFormat("invalid dpi field syntax")); }
    Ok(())
}
