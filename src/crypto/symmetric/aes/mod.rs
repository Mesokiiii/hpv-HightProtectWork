//! SPN symmetric family: stitched 8-block VAES/AES-NI + PCLMULQDQ & bitsliced AES-256-GCM.

#[cfg(target_arch = "x86_64")]
pub mod aes_gcm_stitched;
#[cfg(target_arch = "x86_64")]
pub mod aes_gcm_vaes;
#[cfg(target_arch = "x86_64")]
pub mod aesni;
pub mod gcm;
mod gcm_scalar;
pub mod ghash;
#[cfg(target_arch = "x86_64")]
pub mod ghash_clmul;
#[cfg(target_arch = "x86_64")]
pub mod ghash_clmul_8x;
#[cfg(target_arch = "x86_64")]
mod ghash_clmul_ops;
pub mod keysched;
pub mod sbox;
#[cfg(target_arch = "x86_64")]
mod stitched_asm;
#[cfg(target_arch = "x86_64")]
mod stitched_ops;
#[cfg(target_arch = "x86_64")]
mod vaes_asm;
#[cfg(target_arch = "x86_64")]
mod vaes_ops;

#[cfg(test)]
mod hw_tests;
#[cfg(test)]
mod stitched_tests;

pub use gcm::Aes256Gcm;
pub use ghash::{gf128_mul, Ghash};
pub use keysched::{aes256_encrypt_block, expand_key_256, Aes256RoundKeys};
pub use sbox::{sbox_ct, sub_bytes_ct};
