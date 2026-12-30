//! BLAKE3 deferred compression `Output` node and interior Merkle parent helpers.

use crate::lowlevel::memory::zeroize::Zeroize;

use super::compress::{compress, first_8_words, BLOCK_LEN, OUT_LEN, PARENT, ROOT};

/// Deferred compression output representing either an interior CV or the XOF root.
#[derive(Clone)]
pub struct Output {
    pub input_chaining_value: [u32; 8],
    pub block_words: [u32; 16],
    pub counter: u64,
    pub block_len: u32,
    pub flags: u32,
}

impl Output {
    /// Computes the 8-word (32-byte) chaining value for a non-root tree node.
    #[inline]
    pub fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    /// Squeezes arbitrary-length BLAKE3 XOF output bytes from the tree root.
    pub fn root_output_bytes(&self, out_slice: &mut [u8]) {
        let mut output_block_counter = 0u64;
        for out_chunk in out_slice.chunks_mut(2 * OUT_LEN) {
            let mut words = compress(
                &self.input_chaining_value,
                &self.block_words,
                output_block_counter,
                self.block_len,
                self.flags | ROOT,
            );
            for (word, dst) in words.iter().zip(out_chunk.chunks_mut(4)) {
                let le = word.to_le_bytes();
                dst.copy_from_slice(&le[..dst.len()]);
            }
            words.zeroize();
            output_block_counter += 1;
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.input_chaining_value.zeroize();
        self.block_words.zeroize();
    }
}

/// Builds a parent-node `Output` from left and right child chaining values.
#[inline]
pub fn parent_output(
    left_child_cv: [u32; 8],
    right_child_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_child_cv);
    block_words[8..].copy_from_slice(&right_child_cv);
    Output {
        input_chaining_value: key_words,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: flags | PARENT,
    }
}

/// Computes the 8-word chaining value of an interior Merkle parent node.
#[inline]
pub fn parent_cv(
    left_child_cv: [u32; 8],
    right_child_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> [u32; 8] {
    parent_output(left_child_cv, right_child_cv, key_words, flags).chaining_value()
}
