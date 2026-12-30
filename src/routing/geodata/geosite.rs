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
const MAX_GEOSITE_RECORDS: usize = 500_000;
const MAX_GEOSITE_KEYWORDS: usize = 50_000;
const MAX_GEOSITE_DOMAIN_LEN: usize = 253;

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
    load_geosite_category_with(data, category_code, value, trie, |slot, nv| *slot = nv)
}

/// Same as [`load_geosite_category`], merging duplicate rules via `on_dup`.
pub fn load_geosite_category_with<V: Clone, F: FnMut(&mut V, V)>(
    data: &[u8],
    category_code: &str,
    value: V,
    trie: &mut DomainTrie<V>,
    mut on_dup: F,
) -> Result<GeoSiteStats, ProtoError> {
    let mut stats = GeoSiteStats::default();
    let mut seen = 0usize;
    for field in ProtoIter::new(data) {
        let (fnum, val) = field?;
        if fnum != 1 { continue; }
        let Some(entry_buf) = val.as_bytes() else { continue };
        if !entry_matches_code(entry_buf, category_code)? { continue; }
        for df in ProtoIter::new(entry_buf) {
            let (dfnum, dval) = df?;
            if dfnum == 2 {
                if let Some(dom_buf) = dval.as_bytes() {
                    if seen >= MAX_GEOSITE_RECORDS {
                        return Err(ProtoError::LengthOverflow);
                    }
                    seen += 1;
                    decode_single_domain(dom_buf, &value, trie, &mut stats, &mut on_dup)?;
                }
            }
        }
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

/// Per protobuf last-field-wins semantics, returns the LAST field `1` bytes value as UTF-8.
#[inline]
fn peek_category_code<'a>(entry_buf: &'a [u8]) -> Result<Option<&'a str>, ProtoError> {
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
    Ok(peek_category_code(entry_buf)?.map_or(false, |c| c.eq_ignore_ascii_case(target)))
}

#[inline]
fn decode_single_domain<V: Clone, F: FnMut(&mut V, V)>(
    dom_buf: &[u8],
    value: &V,
    trie: &mut DomainTrie<V>,
    stats: &mut GeoSiteStats,
    on_dup: &mut F,
) -> Result<(), ProtoError> {
    // Proto3 omits enum value 0 (`Plain`), so default `kind` is `DOMAIN_PLAIN`.
    let (mut kind, mut text) = (DOMAIN_PLAIN, "");
    for field in ProtoIter::new(dom_buf) {
        match field? {
            (1, ProtoVal::Varint(k)) => kind = k,
            (2, ProtoVal::Bytes(b)) => text = core::str::from_utf8(b).unwrap_or(""),
            _ => {}
        }
    }
    if text.is_empty() {
        return Ok(());
    }
    if kind == DOMAIN_REGEX {
        stats.regex_skipped += 1;
        return Ok(());
    }
    if text.len() > MAX_GEOSITE_DOMAIN_LEN {
        return Err(ProtoError::LengthOverflow);
    }
    match kind {
        DOMAIN_SUFFIX => {
            trie.insert_suffix_with(text, value.clone(), |s, n| on_dup(s, n));
            stats.suffix_count += 1;
        }
        DOMAIN_FULL => {
            trie.insert_exact_with(text, value.clone(), |s, n| on_dup(s, n));
            stats.exact_count += 1;
        }
        DOMAIN_PLAIN => {
            if stats.keyword_count >= MAX_GEOSITE_KEYWORDS {
                return Err(ProtoError::LengthOverflow);
            }
            trie.insert_keyword_with(text, value.clone(), |s, n| on_dup(s, n));
            stats.keyword_count += 1;
        }
        _ => {}
    }
    Ok(())
}
