//! Streaming BLAKE3 Merkle-tree hasher supporting standard, keyed, and KDF modes.
//!
//! Dispatches multi-chunk inputs (`> 1 KiB`) to 2-way, 5..7-way, and 8-way AVX2
//! leaf compression with parallel 2-way parent reduction when supported.

use crate::lowlevel::memory::zeroize::Zeroize;

use super::compress::{
    words_from_le_bytes_32, CHUNK_LEN, DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL, IV, KEYED_HASH,
    OUT_LEN,
};
use super::tree::{parent_cv, parent_output, ChunkState, Output};

const MAX_CV_STACK: usize = 54;

/// Streaming BLAKE3 hasher (standard hash, keyed MAC, and key derivation modes).
#[repr(C, align(64))]
#[derive(Clone)]
pub struct Blake3Hasher {
    pub(super) chunk_state: ChunkState,
    pub(super) key_words: [u32; 8],
    cv_stack: [[u32; 8]; MAX_CV_STACK],
    cv_stack_len: u8,
    cv_stack_peak: u8,
    pub(super) flags: u32,
}

impl Blake3Hasher {
    #[inline]
    fn new_internal(key_words: [u32; 8], flags: u32) -> Self {
        Self {
            chunk_state: ChunkState::new(key_words, 0, flags),
            key_words,
            cv_stack: [[0u32; 8]; MAX_CV_STACK],
            cv_stack_len: 0,
            cv_stack_peak: 0,
            flags,
        }
    }
    /// Creates a standard unkeyed BLAKE3 hasher.
    #[inline]
    pub fn new() -> Self { Self::new_internal(IV, 0) }
    /// Creates a BLAKE3 keyed-hash (MAC) instance with a 32-byte secret key.
    #[inline]
    pub fn new_keyed(key: &[u8; 32]) -> Self { Self::new_internal(words_from_le_bytes_32(key), KEYED_HASH) }
    /// Creates a BLAKE3 key-derivation hasher bound to domain `context`.
    pub fn new_derive_key(context: &str) -> Self {
        let mut ctx = Self::new_internal(IV, DERIVE_KEY_CONTEXT);
        ctx.update(context.as_bytes());
        let mut key = ctx.finalize();
        let mut words = words_from_le_bytes_32(&key);
        key.zeroize();
        let out = Self::new_internal(words, DERIVE_KEY_MATERIAL);
        words.zeroize();
        out
    }

    #[inline(always)]
    pub(super) fn push_cv(&mut self, cv: [u32; 8]) {
        self.cv_stack[self.cv_stack_len as usize] = cv;
        self.cv_stack_len += 1;
        if self.cv_stack_len > self.cv_stack_peak { self.cv_stack_peak = self.cv_stack_len; }
    }

    pub(super) fn add_chunk_cv(&mut self, mut cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            self.cv_stack_len -= 1;
            cv = parent_cv(self.cv_stack[self.cv_stack_len as usize], cv, self.key_words, self.flags);
            total_chunks >>= 1;
        }
        self.push_cv(cv);
    }

    /// Feeds input bytes into the streaming BLAKE3 Merkle tree.
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let cv = self.chunk_state.chaining_value();
                let next = self.chunk_state.chunk_counter + 1;
                self.add_chunk_cv(cv, next);
                self.chunk_state = ChunkState::new(self.key_words, next, self.flags);
            }
            #[cfg(target_arch = "x86_64")]
            if self.chunk_state.len() == 0
                && input.len() > CHUNK_LEN
                && crate::lowlevel::arch::cpu_features().avx2
                && self.update_avx2_multi(&mut input)
            {
                continue;
            }
            let take = core::cmp::min(CHUNK_LEN - self.chunk_state.len(), input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    fn root_output(&self) -> Output {
        let mut rem = self.cv_stack_len as usize;
        if rem == 0 { return self.chunk_state.output(); }
        rem -= 1;
        let mut out = parent_output(
            self.cv_stack[rem], self.chunk_state.chaining_value(), self.key_words, self.flags,
        );
        while rem > 0 {
            rem -= 1;
            out = parent_output(self.cv_stack[rem], out.chaining_value(), self.key_words, self.flags);
        }
        out
    }

    /// Finalizes and returns the standard 32-byte BLAKE3 digest without mutating state.
    #[inline]
    pub fn finalize(&self) -> [u8; OUT_LEN] {
        let mut out = [0u8; OUT_LEN];
        self.finalize_xof(&mut out);
        out
    }
    /// Finalizes and fills `out` with arbitrary-length BLAKE3 XOF output bytes.
    #[inline]
    pub fn finalize_xof(&self, out: &mut [u8]) { self.root_output().root_output_bytes(out); }
}

impl Default for Blake3Hasher {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl Drop for Blake3Hasher {
    fn drop(&mut self) {
        self.key_words.zeroize();
        for slot in &mut self.cv_stack[..self.cv_stack_peak as usize] { slot.zeroize(); }
        self.cv_stack_len = 0;
        self.cv_stack_peak = 0;
    }
}

/// Computes the one-shot 32-byte BLAKE3 hash of `data`.
#[inline]
pub fn blake3_hash(data: &[u8]) -> [u8; OUT_LEN] {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        if let Some(digest) = unsafe { super::simd_avx2_fast::oneshot_hash_avx2(data) } {
            return digest;
        }
    }
    let mut hasher = Blake3Hasher::new();
    hasher.update(data);
    hasher.finalize()
}
