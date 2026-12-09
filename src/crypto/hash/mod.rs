//! Post-quantum hash, extendable-output (XOF), MAC, and KDF primitives.
//!
//! Provides 100% pure-Rust, zero-allocation implementations of:
//! - FIPS 202 Keccak-f[1600] (5-NOT lane-complemented + 4-way AVX2), SHA3, SHAKE128/256
//! - NIST SP 800-185 KMAC256
//! - BLAKE3 Merkle-tree hash (SSE4.1/AVX2 1x + 8-way AVX2 multi-chunk), XOF, keyed MAC, KDF

pub mod blake3;
pub mod keccak;

#[cfg(test)]
mod tests;

pub use blake3::{
    blake3_derive_key, blake3_derive_key_32, blake3_hash, blake3_keyed_mac, Blake3Hasher,
};
pub use keccak::{
    keccak_f1600, keccak_f1600_x4, kmac256, kmac256_32, kmac256_64, sha3_256, sha3_512, shake128,
    shake256, shake256_x4, shake256_x4_fixed, Kmac256, Sha3_256, Sha3_512, Shake128, Shake128X4,
    Shake256, Sponge,
};
