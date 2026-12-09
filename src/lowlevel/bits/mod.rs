//! Bit-level primitives: endian loads/stores, SWAR word scans, and bit-packing.

pub mod bitpack;
pub mod endian;
pub mod swar;

pub use bitpack::{pack_u16_slice, unpack_u16_slice, BitReader, BitWriter};
pub use endian::{
    load_u128_be, load_u128_le, load_u16_be, load_u16_le, load_u32_be, load_u32_le, load_u64_be,
    load_u64_le, rotl32, rotl64, rotr32, rotr64, store_u128_be, store_u128_le, store_u16_be,
    store_u16_le, store_u32_be, store_u32_le, store_u64_be, store_u64_le,
};
pub use swar::{
    clz_u64, count_byte_swar, ctz_u64, find_byte_swar, has_byte, has_zero_byte, is_ascii_swar,
    popcnt_bytes, popcnt_u32, popcnt_u64, splat_u8, to_ascii_lower_swar,
};
