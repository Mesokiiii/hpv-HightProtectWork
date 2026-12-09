//! Pure-Rust BLAKE3 cryptographic hash, XOF, keyed MAC, and KDF.

pub mod compress;
pub mod hasher;
#[cfg(target_arch = "x86_64")]
mod hasher_avx2;
pub mod kdf;
pub mod output;
#[cfg(target_arch = "x86_64")]
pub(crate) mod simd_avx2;
#[cfg(target_arch = "x86_64")]
pub(crate) mod simd_avx2_2x;
#[cfg(target_arch = "x86_64")]
pub(crate) mod simd_avx2_4x;
#[cfg(target_arch = "x86_64")]
pub(crate) mod simd_avx2_fast;
#[cfg(target_arch = "x86_64")]
pub(crate) mod simd_sse;
pub mod tree;

pub use hasher::{blake3_hash, Blake3Hasher};
pub use kdf::{blake3_derive_key, blake3_derive_key_32, blake3_keyed_mac};
