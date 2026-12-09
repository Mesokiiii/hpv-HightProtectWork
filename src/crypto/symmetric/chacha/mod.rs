//! ARX symmetric family: ChaCha20, HChaCha20, XChaCha20, Poly1305, and AEADs.

pub mod aead;
#[cfg(target_arch = "x86_64")]
pub(crate) mod avx2;
#[cfg(target_arch = "x86_64")]
mod avx2_core;
#[cfg(target_arch = "x86_64")]
mod avx2_xpose;
pub mod core;
pub mod poly1305;
mod poly1305_x4;
mod scalar;
#[cfg(target_arch = "x86_64")]
pub(crate) mod simd_1x;
#[cfg(target_arch = "x86_64")]
pub(crate) mod sse2;
#[cfg(target_arch = "x86_64")]
mod sse2_ops;
pub mod xchacha;

pub use self::core::{chacha20_block, chacha20_xor, hchacha20, quarter_round};
pub use aead::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, open_in_place, open_split,
    seal_in_place,
};
pub use poly1305::Poly1305;
pub use xchacha::{xchacha20_subkey_and_nonce, xchacha20_xor};
