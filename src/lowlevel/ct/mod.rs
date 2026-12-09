//! Constant-time primitives for branchless secret handling.

pub mod compare;
pub mod ops;
pub mod select;

pub use compare::{ct_eq_16, ct_eq_32, ct_eq_slice, ct_is_zero_32};
pub use ops::{
    ct_eq_u32, ct_eq_u64, ct_eq_u8, ct_is_nonzero_u8, ct_is_zero_u32, ct_is_zero_u64,
    ct_is_zero_u8, ct_lt_u32, ct_lt_u64, ct_mask_u32, ct_mask_u64, ct_mask_u8,
};
pub use select::{
    ct_cmov_bytes, ct_cswap_bytes, ct_cswap_u64, ct_select_u32, ct_select_u64, ct_select_u8,
};
