//! Keccak-f[1600], FIPS 202 (SHA3 / SHAKE / 4-way AVX2 SHAKE), and NIST SP 800-185 (KMAC256).

pub mod kmac;
pub mod sha3;
pub mod shake;
pub mod shake_x4;
pub mod sponge;
pub mod state;
#[cfg(target_arch = "x86_64")]
pub(crate) mod state_bmi;
#[cfg(target_arch = "x86_64")]
pub(crate) mod x4_avx2;
mod x4_lanes;

pub use kmac::{kmac256, kmac256_32, kmac256_64, Kmac256};
pub use sha3::{sha3_256, sha3_512, Sha3_256, Sha3_512};
pub use shake::{shake128, shake256, Shake128, Shake256};
pub use shake_x4::{keccak_f1600_x4, shake256_x4, shake256_x4_fixed, Shake128X4};
pub use sponge::Sponge;
pub use state::keccak_f1600;
