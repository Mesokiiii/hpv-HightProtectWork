//! BLAKE3 leaf `ChunkState` with zero-copy block absorption and SIMD CV caching.

use crate::lowlevel::memory::zeroize::Zeroize;

use super::compress::{
    compress, first_8_words, words_from_le_bytes_64, BLOCK_LEN, CHUNK_END, CHUNK_LEN, CHUNK_START,
};
pub use super::output::{parent_cv, parent_output, Output};

/// Streaming state for a single 1024-byte BLAKE3 leaf chunk.
///
/// When `blocks_compressed == 16 && block_len == 0`, `chaining_value` holds the
/// already-finalized leaf CV produced by 8-way AVX2 multi-chunk compression.
#[derive(Clone)]
pub struct ChunkState {
    pub(crate) chaining_value: [u32; 8],
    pub(crate) chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    /// Initializes a leaf chunk state at `chunk_counter`.
    #[inline]
    pub fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            chaining_value: key_words,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    /// Creates a completed 1024-byte chunk state from a precomputed SIMD leaf CV.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn from_precomputed(cv: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            chaining_value: cv,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 16,
            flags,
        }
    }

    /// Creates a partially-absorbed leaf chunk state from 2-way AVX2 precompression.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn from_partial(
        cv: [u32; 8],
        chunk_counter: u64,
        blocks_compressed: u8,
        tail: &[u8],
        flags: u32,
    ) -> Self {
        let mut block = [0u8; BLOCK_LEN];
        block[..tail.len()].copy_from_slice(tail);
        Self {
            chaining_value: cv,
            chunk_counter,
            block,
            block_len: tail.len() as u8,
            blocks_compressed,
            flags,
        }
    }

    /// Total bytes absorbed into this chunk so far (`0..=CHUNK_LEN`).
    #[inline]
    pub fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    /// Returns `CHUNK_START` if no block has been compressed in this chunk yet.
    #[inline]
    pub fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 { CHUNK_START } else { 0 }
    }

    #[inline(always)]
    fn compress_full_block(&mut self, blk: &[u8; BLOCK_LEN]) {
        let block_words = words_from_le_bytes_64(blk);
        self.chaining_value = first_8_words(compress(
            &self.chaining_value,
            &block_words,
            self.chunk_counter,
            BLOCK_LEN as u32,
            self.flags | self.start_flag(),
        ));
        self.blocks_compressed += 1;
    }

    /// Absorbs bytes belonging to this leaf chunk (caller bounds to `CHUNK_LEN`).
    pub fn update(&mut self, mut input: &[u8]) {
        assert!(self.len().checked_add(input.len()).is_some_and(|n| n <= CHUNK_LEN), "ChunkState overflow");
        while !input.is_empty() {
            if self.block_len as usize == BLOCK_LEN {
                let mut blk = self.block;
                self.compress_full_block(&blk);
                blk.zeroize();
                self.block.zeroize();
                self.block_len = 0;
            }
            while self.block_len == 0 && input.len() > BLOCK_LEN {
                let blk: &[u8; BLOCK_LEN] = input[..BLOCK_LEN].try_into().unwrap();
                self.compress_full_block(blk);
                input = &input[BLOCK_LEN..];
            }
            let start = self.block_len as usize;
            let take = core::cmp::min(BLOCK_LEN - start, input.len());
            self.block[start..start + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    /// Returns the finalized 8-word chaining value for this non-root leaf chunk.
    #[inline]
    pub(crate) fn chaining_value(&self) -> [u32; 8] {
        if self.blocks_compressed == 16 && self.block_len == 0 { return self.chaining_value; }
        self.output().chaining_value()
    }

    /// Produces the final `Output` for this leaf chunk with `CHUNK_END` set.
    #[inline]
    pub fn output(&self) -> Output {
        Output {
            input_chaining_value: self.chaining_value,
            block_words: words_from_le_bytes_64(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

impl Drop for ChunkState {
    fn drop(&mut self) {
        self.chaining_value.zeroize();
        self.block.zeroize();
    }
}
