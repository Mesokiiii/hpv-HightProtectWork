//! OS-backed cryptographic randomness (Windows CNG `BCryptGenRandom`).

pub mod csprng;

pub use csprng::{
    fill_random, random_array, random_u32, random_u64, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
