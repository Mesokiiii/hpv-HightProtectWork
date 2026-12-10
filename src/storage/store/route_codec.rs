//! Binary codec and CIDR/pattern validation for persisted routing rules.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::routing::RouteAction;
use crate::storage::format::codec::{put_str, put_u64};
use crate::storage::format::reader::Reader;
use crate::storage::StorageError;

const ROUTE_SCHEMA_V1: u8 = 1;
const MAX_PATTERN_LEN: usize = 512;

/// Matcher dimension for a persisted custom routing rule.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteMatchKind {
    DomainExact = 1,
    DomainSuffix = 2,
    DomainKeyword = 3,
    CidrV4 = 4,
    CidrV6 = 5,
    Process = 6,
}

impl RouteMatchKind {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::DomainExact),
            2 => Some(Self::DomainSuffix),
            3 => Some(Self::DomainKeyword),
            4 => Some(Self::CidrV4),
            5 => Some(Self::CidrV6),
            6 => Some(Self::Process),
            _ => None,
        }
    }
}

/// Persisted custom routing rule mapping a domain, CIDR, or app to [`RouteAction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRule {
    pub id: u64,
    pub match_kind: RouteMatchKind,
    pub pattern: String,
    pub action: RouteAction,
}

/// Validates rule pattern syntax (including IPv4/IPv6 CIDR bounds).
pub fn validate_route_rule(kind: RouteMatchKind, pattern: &str) -> Result<(), StorageError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PATTERN_LEN {
        return Err(StorageError::InvalidFormat("route rule pattern empty or too long"));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(StorageError::InvalidFormat("route pattern contains control bytes"));
    }
    match kind {
        RouteMatchKind::DomainExact | RouteMatchKind::DomainSuffix | RouteMatchKind::DomainKeyword => {
            if trimmed.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '`')) {
                return Err(StorageError::InvalidFormat("domain pattern has forbidden whitespace/quote/ctrl"));
            }
        }
        RouteMatchKind::CidrV4 => { parse_cidr_v4(trimmed)?; }
        RouteMatchKind::CidrV6 => { parse_cidr_v6(trimmed)?; }
        RouteMatchKind::Process => {}
    }
    Ok(())
}

/// Parses an IPv4 CIDR string (`"10.0.0.0/8"`) into `(octets, prefix_len)`.
pub fn parse_cidr_v4(s: &str) -> Result<([u8; 4], u8), StorageError> {
    let (ip_s, pfx_s) = s
        .split_once('/')
        .ok_or(StorageError::InvalidFormat("IPv4 CIDR missing '/' prefix"))?;
    let ip: Ipv4Addr = ip_s
        .parse()
        .map_err(|_| StorageError::InvalidFormat("invalid IPv4 address in CIDR"))?;
    let pfx: u8 = pfx_s
        .parse()
        .map_err(|_| StorageError::InvalidFormat("invalid IPv4 prefix length"))?;
    if pfx > 32 {
        return Err(StorageError::InvalidFormat("IPv4 prefix > 32"));
    }
    Ok((ip.octets(), pfx))
}

/// Parses an IPv6 CIDR string (`"fd00::/8"`) into `(octets, prefix_len)`.
pub fn parse_cidr_v6(s: &str) -> Result<([u8; 16], u8), StorageError> {
    let (ip_s, pfx_s) = s
        .split_once('/')
        .ok_or(StorageError::InvalidFormat("IPv6 CIDR missing '/' prefix"))?;
    let ip: Ipv6Addr = ip_s
        .parse()
        .map_err(|_| StorageError::InvalidFormat("invalid IPv6 address in CIDR"))?;
    let pfx: u8 = pfx_s
        .parse()
        .map_err(|_| StorageError::InvalidFormat("invalid IPv6 prefix length"))?;
    if pfx > 128 {
        return Err(StorageError::InvalidFormat("IPv6 prefix > 128"));
    }
    Ok((ip.octets(), pfx))
}

/// Encodes a [`RouteRule`] into a compact binary WAL payload.
pub fn encode_route_rule(rule: &RouteRule) -> Result<Vec<u8>, StorageError> {
    validate_route_rule(rule.match_kind, &rule.pattern)?;
    let mut out = Vec::with_capacity(24 + rule.pattern.len());
    out.push(ROUTE_SCHEMA_V1);
    put_u64(&mut out, rule.id);
    out.push(rule.match_kind.as_u8());
    out.push(rule.action.as_u8());
    put_str(&mut out, &rule.pattern);
    Ok(out)
}

/// Decodes a [`RouteRule`] from a binary WAL payload.
pub fn decode_route_rule(bytes: &[u8]) -> Result<RouteRule, StorageError> {
    let mut r = Reader::new(bytes);
    if r.get_u8()? != ROUTE_SCHEMA_V1 {
        return Err(StorageError::InvalidFormat("unsupported route rule schema"));
    }
    let id = r.get_u64()?;
    let match_kind = RouteMatchKind::from_u8(r.get_u8()?)
        .ok_or(StorageError::InvalidFormat("unknown RouteMatchKind"))?;
    let action = RouteAction::from_u8(r.get_u8()?)
        .ok_or(StorageError::InvalidFormat("unknown RouteAction"))?;
    let pattern = r.get_str()?;
    if r.remaining() != 0 {
        return Err(StorageError::InvalidFormat("trailing route rule bytes"));
    }
    validate_route_rule(match_kind, &pattern)?;
    Ok(RouteRule {
        id,
        match_kind,
        pattern,
        action,
    })
}
