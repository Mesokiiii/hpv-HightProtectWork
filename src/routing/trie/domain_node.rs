//! Compact flat-arena node and zero-allocation ASCII helpers for `DomainTrie`.

use crate::lowlevel::bits::to_ascii_lower_swar;

pub(crate) const NONE: u32 = u32::MAX;

/// 20-byte cache-friendly trie node stored inside a contiguous `Vec<DomainNode>`.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub(crate) struct DomainNode {
    pub(crate) key: u8,
    _pad: [u8; 3],
    pub(crate) first_child: u32,
    pub(crate) next_sibling: u32,
    pub(crate) exact_val: u32,
    pub(crate) suffix_val: u32,
}

impl DomainNode {
    #[inline(always)]
    pub(crate) const fn new(key: u8) -> Self {
        Self {
            key,
            _pad: [0; 3],
            first_child: NONE,
            next_sibling: NONE,
            exact_val: NONE,
            suffix_val: NONE,
        }
    }
}

/// Branchless ASCII lowercase fold: maps `b'A'..=b'Z'` to `b'a'..=b'z'`.
#[inline(always)]
pub(crate) const fn ascii_lower(b: u8) -> u8 {
    let is_upper = ((b >= b'A') & (b <= b'Z')) as u8;
    b | (is_upper << 5)
}

/// Normalizes a domain slice without allocating: strips surrounding ASCII
/// whitespace, trailing FQDN dots (`.`), and optionally leading dots.
#[inline]
pub(crate) fn trim_domain(raw: &str, strip_leading_dot: bool) -> &[u8] {
    let mut b = raw.as_bytes();
    while let Some(&first) = b.first() {
        if first.is_ascii_whitespace() || (strip_leading_dot && first == b'.') {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last.is_ascii_whitespace() || last == b'.' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

/// Lowercases an ASCII slice using 8-byte SWAR into a compact boxed byte slice.
pub(crate) fn to_lower_boxed(src: &[u8]) -> Box<[u8]> {
    let mut out = src.to_vec();
    to_ascii_lower_swar(&mut out);
    out.into_boxed_slice()
}

/// Zero-allocation ASCII case-insensitive substring search (`needle_lower` is
/// already lowercased). Uses first+last byte pre-filter to skip non-matches fast.
#[inline]
pub(crate) fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 || nlen > haystack.len() {
        return false;
    }
    let (first, last) = (needle_lower[0], needle_lower[nlen - 1]);
    let limit = haystack.len() - nlen;
    let mut i = 0;
    while i <= limit {
        if ascii_lower(haystack[i]) == first && ascii_lower(haystack[i + nlen - 1]) == last {
            let mut j = 1;
            while j + 1 < nlen && ascii_lower(haystack[i + j]) == needle_lower[j] {
                j += 1;
            }
            if j + 1 >= nlen {
                return true;
            }
        }
        i += 1;
    }
    false
}
