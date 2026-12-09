//! Runtime CPU feature detection and SIMD/SWAR accelerated XOR primitives.

pub mod cpuid;
pub mod fallback;
pub mod simd_x86;

pub use cpuid::{cpu_features, has_adx, has_sse41, has_sse42, has_ssse3, CpuFeatures};
pub use fallback::xor_words;
pub use simd_x86::xor_in_place;
