//! Zero-copy V2Ray/Xray `geosite.dat` Protobuf loader into `DomainTrie`.
//!
//! Wire schema: `GeoSiteList { repeated GeoSite entry = 1 }`,
//! `GeoSite { string country_code = 1; repeated Domain domain = 2 }`,
//! `Domain { Type type = 1; string value = 2 }` (`0=Plain, 1=Regex, 2=Domain, 3=Full`).

use crate::routing::trie::DomainTrie;

use super::protobuf::{ProtoError, ProtoIter, ProtoVal};

const DOMAIN_PLAIN: u64 = 0;
const DOMAIN_REGEX: u64 = 1;
const DOMAIN_SUFFIX: u64 = 2;
const DOMAIN_FULL: u64 = 3;

/// Counts of domain rules loaded from a `geosite.dat` category.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct GeoSiteStats {
    pub suffix_count: usize,
    pub exact_count: usize,
    pub keyword_count: usize,
    pub regex_skipped: usize,
}

/// Loads all domains for `category_code` (ASCII case-insensitive) from `geosite.dat`.
pub fn load_geosite_category<V: Clone>(
    data: &[u8],
    category_code: &str,
    value: V,
    trie: &mut DomainTrie<V>,
) -> Result<GeoSiteStats, ProtoError> {
    let mut stats = GeoSiteStats::default();
    for field in ProtoIter::new(data) {
        let (fnum, val) = field?;
        if fnum != 1 {
            continue;
        }
        let Some(entry_buf) = val.as_bytes() else { continue };
        if !entry_matches_code(entry_buf, category_code)? {
            continue;
        }
        decode_geosite_domains(entry_buf, &value, trie, &mut stats)?;
    }
    Ok(stats)
}

/// Lists all category codes present in a `geosite.dat` buffer without copying strings.
pub fn list_geosite_codes<'a>(data: &'a [u8]) -> Result<Vec<&'a str>, ProtoError> {
    let mut codes = Vec::new();
    for field in ProtoIter::new(data) {
        let (fnum, val) = field?;
        if fnum == 1 {
            if let Some(entry_buf) = val.as_bytes() {
                if let Some(code) = peek_category_code(entry_buf)? {
                    codes.push(code);
                }
            }
        }
    }
    Ok(codes)
}

#[inline]
fn peek_category_code<'a>(entry_buf: &'a [u8]) -> Result<Option<&'a str>, ProtoError> {
    for field in ProtoIter::new(entry_buf) {
        let (fnum, val) = field?;
        if fnum == 1 {
            return Ok(val.as_str());
        }
    }
    Ok(None)
}

#[inline]
fn entry_matches_code(entry_buf: &[u8], target: &str) -> Result<bool, ProtoError> {
    Ok(peek_category_code(entry_buf)?.map_or(false, |c| c.eq_ignore_ascii_case(target)))
}

fn decode_geosite_domains<V: Clone>(
    entry_buf: &[u8],
    value: &V,
    trie: &mut DomainTrie<V>,
    stats: &mut GeoSiteStats,
) -> Result<(), ProtoError> {
    for field in ProtoIter::new(entry_buf) {
        let (fnum, val) = field?;
        if fnum == 2 {
            if let Some(dom_buf) = val.as_bytes() {
                decode_single_domain(dom_buf, value, trie, stats)?;
            }
        }
    }
    Ok(())
}

#[inline]
fn decode_single_domain<V: Clone>(
    dom_buf: &[u8],
    value: &V,
    trie: &mut DomainTrie<V>,
    stats: &mut GeoSiteStats,
) -> Result<(), ProtoError> {
    // Proto3 omits enum value 0 (`Plain`), so default `kind` is `DOMAIN_PLAIN`.
    let (mut kind, mut text) = (DOMAIN_PLAIN, "");
    for field in ProtoIter::new(dom_buf) {
        match field? {
            (1, ProtoVal::Varint(k)) => kind = k,
            (2, ProtoVal::Bytes(b)) => {
                if let Ok(s) = core::str::from_utf8(b) {
                    text = s;
                }
            }
            _ => {}
        }
    }
    if text.is_empty() {
        return Ok(());
    }
    match kind {
        DOMAIN_SUFFIX => { trie.insert_suffix(text, value.clone()); stats.suffix_count += 1; }
        DOMAIN_FULL => { trie.insert_exact(text, value.clone()); stats.exact_count += 1; }
        DOMAIN_PLAIN => { trie.insert_keyword(text, value.clone()); stats.keyword_count += 1; }
        DOMAIN_REGEX => stats.regex_skipped += 1,
        _ => {}
    }
    Ok(())
}
