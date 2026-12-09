//! FIPS 203 Algorithms 7 & 8 sampling: `SampleNTT` (SHAKE128 x1/x4) and `SamplePolyCBD_2`,
//! with runtime AVX2 acceleration and bit-exact portable scalar fallbacks.

pub mod cbd;
pub mod ntt_sample;

pub use cbd::{sample_cbd2_prf, sample_cbd2_vec, sample_poly_cbd2};
#[cfg(test)]
pub(crate) use cbd::sample_poly_cbd2_scalar;
pub use ntt_sample::{sample_ntt, sample_ntt_x4};
pub(crate) use ntt_sample::sample_ntt_x4_into;
#[cfg(test)]
pub(crate) use ntt_sample::{rej_uniform_block_scalar, SHAKE128_RATE};
