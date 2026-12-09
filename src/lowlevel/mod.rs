//! Low-level bit, SWAR, constant-time, cache-aligned memory, and SIMD primitives.

pub mod arch;
pub mod bits;
pub mod compress;
pub mod ct;
pub mod memory;

#[cfg(test)]
mod tests;

pub use arch::{cpu_features, has_sse42, xor_in_place, xor_words, CpuFeatures};
pub use bits::{
    find_byte_swar, pack_u16_slice, to_ascii_lower_swar, unpack_u16_slice, BitReader, BitWriter,
};
pub use compress::{
    compress_block, compress_if_beneficial, decompress_block, decompress_framed,
    decompress_framed_into, max_compressed_len, CompressError,
};
pub use ct::{
    ct_cmov_bytes, ct_cswap_bytes, ct_cswap_u64, ct_eq_16, ct_eq_32, ct_eq_slice, ct_eq_u32,
    ct_eq_u64, ct_eq_u8, ct_is_nonzero_u8, ct_is_zero_32, ct_is_zero_u32, ct_is_zero_u64,
    ct_is_zero_u8, ct_lt_u32, ct_lt_u64, ct_mask_u32, ct_mask_u64, ct_mask_u8, ct_select_u32,
    ct_select_u64, ct_select_u8,
};
pub use memory::{
    zeroize_bytes, zeroize_slice, CacheAligned, FixedSlab, SecretBuf, SpscRing, Zeroize,
    CACHE_LINE_SIZE,
};
