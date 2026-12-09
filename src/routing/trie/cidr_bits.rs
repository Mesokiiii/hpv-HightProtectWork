//! Compact node layouts and bit-mask helpers shared by IPv4/IPv6 CIDR radix tries.

pub(crate) const NONE: u32 = u32::MAX;

/// 20-byte cache-friendly IPv4 radix node stored in a flat `Vec<NodeV4>`.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub(crate) struct NodeV4 {
    pub(crate) children: [u32; 2],
    pub(crate) val_idx: u32,
    pub(crate) prefix: u32,
    pub(crate) prefix_len: u8,
    _pad: [u8; 3],
}

impl NodeV4 {
    #[inline(always)]
    pub(crate) const fn new(prefix: u32, prefix_len: u8, val_idx: u32) -> Self {
        Self { children: [NONE; 2], val_idx, prefix, prefix_len, _pad: [0; 3] }
    }
}

/// 32-byte (half cache-line) IPv6 radix node stored in a flat `Vec<NodeV6>`.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub(crate) struct NodeV6 {
    pub(crate) prefix: u128,
    pub(crate) children: [u32; 2],
    pub(crate) val_idx: u32,
    pub(crate) prefix_len: u8,
    _pad: [u8; 3],
}

impl NodeV6 {
    #[inline(always)]
    pub(crate) const fn new(prefix: u128, prefix_len: u8, val_idx: u32) -> Self {
        Self { prefix, children: [NONE; 2], val_idx, prefix_len, _pad: [0; 3] }
    }
}

#[inline(always)]
pub(crate) const fn mask_v4(len: u8) -> u32 {
    if len == 0 { 0 } else if len >= 32 { u32::MAX } else { u32::MAX << (32 - len) }
}

#[inline(always)]
pub(crate) const fn bit_at_v4(ip: u32, pos: u8) -> usize {
    ((ip >> (31 - pos)) & 1) as usize
}

#[inline(always)]
pub(crate) const fn common_prefix_v4(a: u32, b: u32, max_len: u8) -> u8 {
    let lz = (a ^ b).leading_zeros() as u8;
    if lz < max_len { lz } else { max_len }
}

#[inline(always)]
pub(crate) const fn mask_v6(len: u8) -> u128 {
    if len == 0 { 0 } else if len >= 128 { u128::MAX } else { u128::MAX << (128 - len) }
}

#[inline(always)]
pub(crate) const fn bit_at_v6(ip: u128, pos: u8) -> usize {
    ((ip >> (127 - pos)) & 1) as usize
}

#[inline(always)]
pub(crate) const fn common_prefix_v6(a: u128, b: u128, max_len: u8) -> u8 {
    let lz = (a ^ b).leading_zeros() as u8;
    if lz < max_len { lz } else { max_len }
}
