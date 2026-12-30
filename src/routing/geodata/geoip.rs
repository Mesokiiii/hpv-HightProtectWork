//! Zero-copy V2Ray/Xray `geoip.dat` Protobuf loader into `CidrTrieV4` & `CidrTrieV6`.
//!
//! Wire schema: `GeoIPList { repeated GeoIP entry = 1 }`,
//! `GeoIP { string country_code = 1; repeated CIDR cidr = 2 }`,
//! `CIDR { bytes ip = 1; uint32 prefix = 2 }`.

use crate::lowlevel::bits::endian::{load_u128_be, load_u32_be};
use crate::routing::trie::{CidrTrieV4, CidrTrieV6};

use super::protobuf::{ProtoError, ProtoIter, ProtoVal};

/// Counts of IPv4 and IPv6 CIDR prefixes loaded from a `geoip.dat` entry.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct GeoIpStats {
    pub ipv4_count: usize,
    pub ipv6_count: usize,
}

/// Loads all CIDR prefixes for `country_code` (ASCII case-insensitive) into `v4`/`v6`.
pub fn load_geoip_country<V: Clone>(
    data: &[u8],
    country_code: &str,
    value: V,
    v4: &mut CidrTrieV4<V>,
    v6: &mut CidrTrieV6<V>,
) -> Result<GeoIpStats, ProtoError> {
    load_geoip_country_with(data, country_code, value, v4, v6, |slot, nv| *slot = nv)
}

/// Same as [`load_geoip_country`], merging duplicate CIDRs via `on_dup`.
pub fn load_geoip_country_with<V: Clone, F: FnMut(&mut V, V)>(
    data: &[u8],
    country_code: &str,
    value: V,
    v4: &mut CidrTrieV4<V>,
    v6: &mut CidrTrieV6<V>,
    mut on_dup: F,
) -> Result<GeoIpStats, ProtoError> {
    let mut stats = GeoIpStats::default();
    for field in ProtoIter::new(data) {
        let (fnum, val) = field?;
        if fnum != 1 {
            continue;
        }
        let Some(entry_buf) = val.as_bytes() else { continue };
        if !entry_matches_code(entry_buf, country_code)? {
            continue;
        }
        decode_geoip_cidrs(entry_buf, &value, v4, v6, &mut stats, &mut on_dup)?;
    }
    Ok(stats)
}

/// Lists all country codes present in a `geoip.dat` buffer without copying strings.
pub fn list_geoip_codes<'a>(data: &'a [u8]) -> Result<Vec<&'a str>, ProtoError> {
    let mut codes = Vec::new();
    for field in ProtoIter::new(data) {
        let (fnum, val) = field?;
        if fnum == 1 {
            if let Some(entry_buf) = val.as_bytes() {
                if let Some(code) = peek_country_code(entry_buf)? {
                    codes.push(code);
                }
            }
        }
    }
    Ok(codes)
}

/// Per protobuf last-field-wins semantics, returns the LAST field `1` bytes value as UTF-8.
#[inline]
fn peek_country_code<'a>(entry_buf: &'a [u8]) -> Result<Option<&'a str>, ProtoError> {
    let mut last = None;
    for field in ProtoIter::new(entry_buf) {
        let (fnum, val) = field?;
        if fnum == 1 && val.as_bytes().is_some() {
            last = val.as_str();
        }
    }
    Ok(last)
}

#[inline]
fn entry_matches_code(entry_buf: &[u8], target: &str) -> Result<bool, ProtoError> {
    Ok(peek_country_code(entry_buf)?.map_or(false, |c| c.eq_ignore_ascii_case(target)))
}

fn decode_geoip_cidrs<V: Clone, F: FnMut(&mut V, V)>(
    entry_buf: &[u8],
    value: &V,
    v4: &mut CidrTrieV4<V>,
    v6: &mut CidrTrieV6<V>,
    stats: &mut GeoIpStats,
    on_dup: &mut F,
) -> Result<(), ProtoError> {
    for field in ProtoIter::new(entry_buf) {
        let (fnum, val) = field?;
        if fnum == 2 {
            if let Some(cidr_buf) = val.as_bytes() {
                decode_single_cidr(cidr_buf, value, v4, v6, stats, on_dup)?;
            }
        }
    }
    Ok(())
}

#[inline]
fn decode_single_cidr<V: Clone, F: FnMut(&mut V, V)>(
    cidr_buf: &[u8],
    value: &V,
    v4: &mut CidrTrieV4<V>,
    v6: &mut CidrTrieV6<V>,
    stats: &mut GeoIpStats,
    on_dup: &mut F,
) -> Result<(), ProtoError> {
    let (mut ip_bytes, mut prefix): (&[u8], u64) = (&[], 0);
    for field in ProtoIter::new(cidr_buf) {
        match field? {
            (1, ProtoVal::Bytes(b)) => ip_bytes = b,
            (2, ProtoVal::Varint(p)) => prefix = p,
            _ => {}
        }
    }
    match ip_bytes.len() {
        4 => {
            if prefix > 32 {
                return Err(ProtoError::LengthOverflow);
            }
            v4.insert_with(load_u32_be(ip_bytes), prefix as u8, value.clone(), |s, n| on_dup(s, n));
            stats.ipv4_count += 1;
        }
        16 => {
            if prefix > 128 {
                return Err(ProtoError::LengthOverflow);
            }
            v6.insert_with(load_u128_be(ip_bytes), prefix as u8, value.clone(), |s, n| on_dup(s, n));
            stats.ipv6_count += 1;
        }
        _ => {}
    }
    Ok(())
}
