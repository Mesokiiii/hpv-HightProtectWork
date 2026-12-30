//! x86_64 AVX2 multi-chunk streaming dispatcher for `Blake3Hasher::update`.
//!
//! Routes aligned chunk runs (`> 1 KiB`) across 8-way, 5..7-way, 2-way full,
//! and 2-way partial AVX2 leaf engines with parallel 2-way parent merging.

#![cfg(target_arch = "x86_64")]

use crate::lowlevel::memory::zeroize::Zeroize;

use super::compress::{BLOCK_LEN, CHUNK_LEN};
use super::hasher::Blake3Hasher;
use super::simd_avx2::{compress_n_avx2, compress_x8_avx2};
use super::simd_avx2_4x::{
    compress_x2_full_avx2, compress_x2_parents_avx2, compress_x2_partial_avx2, merge_8_cvs_avx2,
};
use super::tree::ChunkState;

impl Blake3Hasher {
    fn update_8_chunks_avx2(&mut self, data: &[u8], exact: bool) {
        let chunks: &[u8; 8 * CHUNK_LEN] = data.try_into().unwrap();
        let base = self.chunk_state.chunk_counter;
        let mut cvs = unsafe { compress_x8_avx2(chunks, &self.key_words, base, self.flags) };
        if (base & 7) == 0 && !exact {
            let mut sub = unsafe { merge_8_cvs_avx2(&cvs, &self.key_words, self.flags) };
            self.add_chunk_cv(sub, (base + 8) >> 3);
            sub.zeroize();
            self.chunk_state = ChunkState::new(self.key_words, base + 8, self.flags);
        } else if (base & 7) == 0 && exact {
            let [mut p01, mut p23] = unsafe {
                compress_x2_parents_avx2(&cvs[0], &cvs[1], &cvs[2], &cvs[3], &self.key_words, self.flags)
            };
            let [mut p03, mut p45] = unsafe {
                compress_x2_parents_avx2(&p01, &p23, &cvs[4], &cvs[5], &self.key_words, self.flags)
            };
            self.push_cv(p03);
            self.push_cv(p45);
            self.push_cv(cvs[6]);
            self.chunk_state = ChunkState::from_precomputed(cvs[7], base + 7, self.flags);
            p01.zeroize(); p23.zeroize(); p03.zeroize(); p45.zeroize();
        } else {
            for k in 0..7 { self.add_chunk_cv(cvs[k], base + (k as u64) + 1); }
            if exact {
                self.chunk_state = ChunkState::from_precomputed(cvs[7], base + 7, self.flags);
            } else {
                self.add_chunk_cv(cvs[7], base + 8);
                self.chunk_state = ChunkState::new(self.key_words, base + 8, self.flags);
            }
        }
        cvs.zeroize();
    }

    fn update_5to7_chunks_avx2(&mut self, data: &[u8], n: usize, exact: bool) {
        let base = self.chunk_state.chunk_counter;
        let mut cvs = unsafe { compress_n_avx2(data, n, &self.key_words, base, self.flags) };
        for k in 0..(n - 1) { self.add_chunk_cv(cvs[k], base + (k as u64) + 1); }
        if exact {
            self.chunk_state = ChunkState::from_precomputed(cvs[n - 1], base + (n as u64) - 1, self.flags);
        } else {
            self.add_chunk_cv(cvs[n - 1], base + (n as u64));
            self.chunk_state = ChunkState::new(self.key_words, base + (n as u64), self.flags);
        }
        cvs.zeroize();
    }

    fn update_2_chunks_avx2(&mut self, data: &[u8], exact: bool) {
        let chunks: &[u8; 2 * CHUNK_LEN] = data.try_into().unwrap();
        let base = self.chunk_state.chunk_counter;
        let mut cvs = unsafe { compress_x2_full_avx2(chunks, &self.key_words, base, self.flags) };
        self.add_chunk_cv(cvs[0], base + 1);
        if exact {
            self.chunk_state = ChunkState::from_precomputed(cvs[1], base + 1, self.flags);
        } else {
            self.add_chunk_cv(cvs[1], base + 2);
            self.chunk_state = ChunkState::new(self.key_words, base + 2, self.flags);
        }
        cvs.zeroize();
    }

    pub(super) fn update_avx2_multi(&mut self, input: &mut &[u8]) -> bool {
        let len = input.len();
        if len >= 8 * CHUNK_LEN {
            self.update_8_chunks_avx2(&input[..8 * CHUNK_LEN], len == 8 * CHUNK_LEN);
            *input = &input[8 * CHUNK_LEN..];
            return true;
        }
        if len >= 5 * CHUNK_LEN {
            let n = len / CHUNK_LEN;
            let bytes = n * CHUNK_LEN;
            self.update_5to7_chunks_avx2(&input[..bytes], n, len == bytes);
            *input = &input[bytes..];
            return true;
        }
        if len >= 2 * CHUNK_LEN {
            self.update_2_chunks_avx2(&input[..2 * CHUNK_LEN], len == 2 * CHUNK_LEN);
            *input = &input[2 * CHUNK_LEN..];
            return true;
        }
        if len > CHUNK_LEN {
            let chunk0: &[u8; CHUNK_LEN] = input[..CHUNK_LEN].try_into().unwrap();
            let chunk1 = &input[CHUNK_LEN..];
            let full_b1 = (chunk1.len() - 1) >> 6;
            let base = self.chunk_state.chunk_counter;
            let (mut cv0, mut cv1_part) = unsafe {
                compress_x2_partial_avx2(chunk0, chunk1, full_b1, &self.key_words, base, self.flags)
            };
            self.add_chunk_cv(cv0, base + 1);
            let tail = &chunk1[full_b1 * BLOCK_LEN..];
            self.chunk_state = ChunkState::from_partial(cv1_part, base + 1, full_b1 as u8, tail, self.flags);
            cv0.zeroize(); cv1_part.zeroize();
            *input = &[];
            return true;
        }
        false
    }
}
