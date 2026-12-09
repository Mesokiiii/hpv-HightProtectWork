//! Constant-time Curve25519 prime field arithmetic `GF(2^255 - 19)`.
//!
//! Shared between RFC 7748 X25519 and RFC 8032 Ed25519.

#[cfg(target_arch = "x86_64")]
pub mod bmi2;
pub mod encode;
pub mod invert;
pub mod limbs;
pub mod mul;

pub use invert::sqrt_ratio_i;
pub use limbs::{Fe, MASK51};
