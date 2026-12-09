//! NIST FIPS 203 ML-KEM-1024 (Category 5) pure constant-time implementation.

#[cfg(target_arch = "x86_64")]
pub(crate) mod avx2;

pub mod codec;
pub mod indcpa;
pub mod kem1024;
pub mod ntt;
pub mod params;
pub mod poly;
pub mod polyvec;
pub mod sample;
pub mod types;

#[cfg(test)]
mod tests;

pub use kem1024::{decaps, encaps_from_coins, keygen_from_seed};
pub use params::{CT_BYTES, DK_BYTES, EK_BYTES, SS_BYTES};
pub use types::{MlKem1024Ct, MlKem1024Dk, MlKem1024Ek, MlKem1024Ss, MlKemError};
