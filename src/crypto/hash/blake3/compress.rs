//! BLAKE3 core compression function, constants, and precomputed message schedule.
//!
//! Dispatches single-block compressions via O(1) cached CPUID to VEX-encoded AVX2
//! or SSSE3/SSE4.1 (`pshufb` rotations) with a 100% portable scalar fallback.

/// Standard BLAKE3 digest length in bytes.
pub const OUT_LEN: usize = 32;
/// Keyed BLAKE3 key length in bytes.
pub const KEY_LEN: usize = 32;
/// BLAKE3 compression block length in bytes.
pub const BLOCK_LEN: usize = 64;
/// BLAKE3 Merkle leaf chunk length in bytes.
pub const CHUNK_LEN: usize = 1024;

/// Domain separation flags defined by the BLAKE3 specification.
pub const CHUNK_START: u32 = 1 << 0;
pub const CHUNK_END: u32 = 1 << 1;
pub const PARENT: u32 = 1 << 2;
pub const ROOT: u32 = 1 << 3;
pub const KEYED_HASH: u32 = 1 << 4;
pub const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
pub const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

/// BLAKE3 initialization vector (identical to SHA-256 / BLAKE2s IV).
pub const IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];

/// Precomputed 7-round message word schedules derived from the BLAKE3 permutation.
pub const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

/// BLAKE3 quarter-round mixing function `G`.
#[inline(always)]
pub fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

/// Applies one full BLAKE3 round (4 column + 4 diagonal quarter-rounds).
#[inline(always)]
pub fn round(state: &mut [u32; 16], m: &[u32; 16], schedule: &[usize; 16]) {
    g(state, 0, 4, 8, 12, m[schedule[0]], m[schedule[1]]);
    g(state, 1, 5, 9, 13, m[schedule[2]], m[schedule[3]]);
    g(state, 2, 6, 10, 14, m[schedule[4]], m[schedule[5]]);
    g(state, 3, 7, 11, 15, m[schedule[6]], m[schedule[7]]);
    g(state, 0, 5, 10, 15, m[schedule[8]], m[schedule[9]]);
    g(state, 1, 6, 11, 12, m[schedule[10]], m[schedule[11]]);
    g(state, 2, 7, 8, 13, m[schedule[12]], m[schedule[13]]);
    g(state, 3, 4, 9, 14, m[schedule[14]], m[schedule[15]]);
}

/// Portable scalar 7-round BLAKE3 compression returning all 16 output words.
#[inline]
pub fn compress_scalar(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        IV[0],             IV[1],             IV[2],             IV[3],
        counter as u32,    (counter >> 32) as u32, block_len,    flags,
    ];
    for schedule in &MSG_SCHEDULE {
        round(&mut state, block_words, schedule);
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

/// Runs the 7-round BLAKE3 compression function with runtime SIMD dispatch.
#[inline]
pub fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    #[cfg(target_arch = "x86_64")]
    {
        if crate::lowlevel::arch::cpu_features().avx2 {
            return unsafe {
                super::simd_sse::compress_avx2_1x(
                    chaining_value, block_words, counter, block_len, flags,
                )
            };
        }
        if crate::lowlevel::arch::has_sse41() && crate::lowlevel::arch::has_ssse3() {
            return unsafe {
                super::simd_sse::compress_sse41(
                    chaining_value, block_words, counter, block_len, flags,
                )
            };
        }
    }
    compress_scalar(chaining_value, block_words, counter, block_len, flags)
}

/// Extracts the truncated 8-word chaining value from a compression output.
#[inline(always)]
pub fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

/// Parses 32 little-endian bytes into 8 `u32` words.
#[inline(always)]
pub fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for i in 0..8 {
        let o = i * 4;
        out[i] = u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    }
    out
}

/// Parses 64 little-endian bytes into 16 `u32` words.
#[inline(always)]
pub fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    for i in 0..16 {
        let o = i * 4;
        out[i] = u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    }
    out
}
