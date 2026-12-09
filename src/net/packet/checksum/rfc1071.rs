//! RFC 1071 Internet checksum, IPv4/IPv6 pseudo-header accumulators,
//! and RFC 1624 O(1) incremental checksum updates for zero-copy NAT.

use super::swar_sum::{checksum_accumulate_u64, fold_u32_to_u16};

/// Finalizes a one's complement accumulator into the transmitted 16-bit
/// RFC 1071 checksum (`!fold(acc)`).
#[inline(always)]
pub const fn finish_checksum(acc: u32) -> u16 {
    !fold_u32_to_u16(acc)
}

/// Finalizes a UDP checksum per RFC 768: a computed `0x0000` is transmitted
/// as `0xFFFF` so it is not confused with "checksum disabled".
#[inline(always)]
pub const fn finish_udp_checksum(acc: u32) -> u16 {
    let csum = finish_checksum(acc);
    if csum == 0 {
        0xFFFF
    } else {
        csum
    }
}

/// Computes the 16-bit RFC 1071 Internet checksum over `data`.
///
/// For a valid header/segment that includes its own checksum field,
/// `internet_checksum(buf) == 0`.
#[inline]
pub fn internet_checksum(data: &[u8]) -> u16 {
    finish_checksum(checksum_accumulate_u64(data))
}

/// Computes the un-complemented IPv4 L4 pseudo-header checksum accumulator
/// (RFC 793 / RFC 768) in big-endian 16-bit word order (`0..=0xFFFF`).
#[inline]
pub const fn ipv4_pseudo_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
    let sum = (u16::from_be_bytes([src[0], src[1]]) as u32)
        + (u16::from_be_bytes([src[2], src[3]]) as u32)
        + (u16::from_be_bytes([dst[0], dst[1]]) as u32)
        + (u16::from_be_bytes([dst[2], dst[3]]) as u32)
        + (proto as u32)
        + (len as u32);
    fold_u32_to_u16(sum) as u32
}

/// Computes the un-complemented IPv6 L4 pseudo-header checksum accumulator
/// (RFC 8200 Section 8.1) in big-endian 16-bit word order (`0..=0xFFFF`).
#[inline]
pub const fn ipv6_pseudo_checksum(
    src: [u8; 16],
    dst: [u8; 16],
    next_header: u8,
    len: u32,
) -> u32 {
    let mut sum = (len >> 16) + (len & 0xFFFF) + (next_header as u32);
    let mut i = 0;
    while i < 16 {
        sum += u16::from_be_bytes([src[i], src[i + 1]]) as u32;
        sum += u16::from_be_bytes([dst[i], dst[i + 1]]) as u32;
        i += 2;
    }
    fold_u32_to_u16(sum) as u32
}

/// RFC 1624 Equation 3 O(1) incremental checksum update for a 16-bit word:
/// `HC' = ~(~HC + ~m + m')`.
///
/// Properly handles the RFC 1141 `-0` (`0xFFFF`) edge case.
#[inline(always)]
pub const fn incremental_update_u16(old_sum: u16, old_val: u16, new_val: u16) -> u16 {
    let sum = (!old_sum as u32) + (!old_val as u32) + (new_val as u32);
    !fold_u32_to_u16(sum)
}

/// RFC 1624 O(1) incremental checksum update for an aligned 32-bit field
/// (e.g., an IPv4 address rewritten during NAT).
#[inline(always)]
pub const fn incremental_update_u32(old_sum: u16, old_val: u32, new_val: u32) -> u16 {
    let old_hi = (old_val >> 16) as u16;
    let old_lo = old_val as u16;
    let new_hi = (new_val >> 16) as u16;
    let new_lo = new_val as u16;
    let sum = (!old_sum as u32)
        + (!old_hi as u32)
        + (!old_lo as u32)
        + (new_hi as u32)
        + (new_lo as u32);
    !fold_u32_to_u16(sum)
}

/// RFC 1624 O(1) incremental checksum update for UDP (RFC 768 semantics):
/// preserves `0x0000` (checksum disabled) and maps computed `0x0000` -> `0xFFFF`.
#[inline(always)]
pub const fn incremental_update_udp_u16(old_sum: u16, old_val: u16, new_val: u16) -> u16 {
    if old_sum == 0 {
        return 0;
    }
    let next = incremental_update_u16(old_sum, old_val, new_val);
    if next == 0 {
        0xFFFF
    } else {
        next
    }
}

/// RFC 1624 O(1) incremental checksum update for a 32-bit field in UDP
/// (e.g., IPv4 pseudo-header address rewrite during NAT).
#[inline(always)]
pub const fn incremental_update_udp_u32(old_sum: u16, old_val: u32, new_val: u32) -> u16 {
    if old_sum == 0 {
        return 0;
    }
    let next = incremental_update_u32(old_sum, old_val, new_val);
    if next == 0 {
        0xFFFF
    } else {
        next
    }
}
