//! 64-bit SWAR folding RFC 1071 Internet checksum accumulator.
//!
//! Processes 32 bytes/iter (4x unrolled 64-bit lanes with dual carry chains)
//! and 8 bytes/iter remainder using native-endian loads + end-around carry
//! accumulation, performing a single endianness swap on the final 16-bit fold
//! (RFC 1071 Section 2(B) byte-order independence). Zero branches in hot loops.

#[cfg(target_endian = "big")]
use crate::lowlevel::bits::endian::load_u64_be as load_ne_u64;
#[cfg(target_endian = "little")]
use crate::lowlevel::bits::endian::load_u64_le as load_ne_u64;

/// Branchless 64-bit addition with end-around carry: `acc + val + carry`.
///
/// Invariant: `u64::MAX + u64::MAX = 2^65 - 2`, so adding `carry as u64`
/// to the wrapped sum can never overflow a second time.
#[inline(always)]
pub const fn adc_u64(acc: u64, val: u64) -> u64 {
    let (sum, carry) = acc.overflowing_add(val);
    sum.wrapping_add(carry as u64)
}

/// Branchlessly folds a 64-bit one's complement accumulator down to 16 bits.
#[inline(always)]
pub const fn fold_u64_to_u16(mut sum: u64) -> u16 {
    sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
    sum = (sum & 0xFFFF_FFFF) + (sum >> 32);
    fold_u32_to_u16(sum as u32)
}

/// Branchlessly folds a 32-bit one's complement accumulator down to 16 bits.
#[inline(always)]
pub const fn fold_u32_to_u16(mut sum: u32) -> u16 {
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum as u16
}

/// Computes the un-complemented RFC 1071 one's complement sum of `data`,
/// normalized to big-endian 16-bit word order in `0..=0xFFFF` (returned as `u32`
/// so multiple accumulators and pseudo-headers compose by direct addition).
///
/// Odd trailing bytes are right-padded with zero per RFC 1071.
#[inline]
pub fn checksum_accumulate_u64(data: &[u8]) -> u32 {
    let mut acc0: u64 = 0;
    let mut acc1: u64 = 0;

    let chunks32 = data.chunks_exact(32);
    let rem32 = chunks32.remainder();
    for block in chunks32 {
        acc0 = adc_u64(acc0, load_ne_u64(&block[0..8]));
        acc1 = adc_u64(acc1, load_ne_u64(&block[8..16]));
        acc0 = adc_u64(acc0, load_ne_u64(&block[16..24]));
        acc1 = adc_u64(acc1, load_ne_u64(&block[24..32]));
    }

    let chunks8 = rem32.chunks_exact(8);
    let tail = chunks8.remainder();
    for block in chunks8 {
        acc0 = adc_u64(acc0, load_ne_u64(block));
    }

    // Zero-pad 0..7 trailing bytes into an 8-byte native word.
    let mut pad = [0u8; 8];
    pad[..tail.len()].copy_from_slice(tail);
    acc0 = adc_u64(acc0, load_ne_u64(&pad));

    let folded = fold_u64_to_u16(adc_u64(acc0, acc1));

    #[cfg(target_endian = "little")]
    let be_sum = folded.swap_bytes();
    #[cfg(target_endian = "big")]
    let be_sum = folded;

    be_sum as u32
}
