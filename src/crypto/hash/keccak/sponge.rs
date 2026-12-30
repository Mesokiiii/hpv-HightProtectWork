//! Generic cache-aligned Keccak sponge construction (`Sponge<RATE>`).
//!
//! Performs 64-bit lane-aligned absorption and squeezing with zero heap
//! allocations, BMI1/BMI2 multi-block dispatch, and volatile zeroization on `Drop`.

use crate::lowlevel::memory::zeroize::Zeroize;

use super::state::keccak_f1600;

/// Cache-line-aligned Keccak-f[1600] sponge parameterized by byte rate `RATE`.
#[repr(C, align(64))]
#[derive(Clone)]
pub struct Sponge<const RATE: usize> {
    state: [u64; 25],
    pos: usize,
}

impl<const RATE: usize> Sponge<RATE> {
    /// Creates a zero-initialized sponge ready for absorption.
    #[inline]
    pub const fn new() -> Self {
        const { assert!(RATE > 0 && RATE <= 200 && RATE % 8 == 0); }
        Self { state: [0u64; 25], pos: 0 }
    }

    /// Absorbs arbitrary-length `data` into the sponge state.
    pub fn absorb(&mut self, mut data: &[u8]) {
        debug_assert!(RATE > 0 && RATE <= 200 && RATE % 8 == 0);
        if self.pos != 0 && !data.is_empty() {
            let take = core::cmp::min(RATE - self.pos, data.len());
            for &b in &data[..take] {
                self.state[self.pos >> 3] ^= (b as u64) << ((self.pos & 7) << 3);
                self.pos += 1;
            }
            data = &data[take..];
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
        if data.len() >= RATE {
            #[cfg(target_arch = "x86_64")]
            if super::state_bmi::has_bmi1_bmi2() {
                let full_len = data.len() - (data.len() % RATE);
                unsafe { super::state_bmi::absorb_blocks_bmi::<RATE>(&mut self.state, &data[..full_len]) };
                data = &data[full_len..];
            }
            if data.len() >= RATE {
                let lanes = RATE >> 3;
                let mut blocks = data.chunks_exact(RATE);
                for block in &mut blocks {
                    for (dst, w) in self.state[..lanes].iter_mut().zip(block.chunks_exact(8)) {
                        *dst ^= u64::from_le_bytes(w.try_into().unwrap());
                    }
                    keccak_f1600(&mut self.state);
                }
                data = blocks.remainder();
            }
        }
        let mut words = data.chunks_exact(8);
        for w in &mut words {
            self.state[self.pos >> 3] ^= u64::from_le_bytes(w.try_into().unwrap());
            self.pos += 8;
        }
        for &b in words.remainder() {
            self.state[self.pos >> 3] ^= (b as u64) << ((self.pos & 7) << 3);
            self.pos += 1;
        }
    }

    /// Zero-pads the current partial rate block to the next block boundary.
    #[inline]
    pub fn pad_to_block(&mut self) {
        if self.pos != 0 {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
    }

    /// Applies FIPS 202 `domain_sep || 0* || 1` (`pad10*1`) padding and permutes.
    #[inline]
    pub fn finalize_pad(&mut self, domain_sep: u8) {
        debug_assert!(self.pos < RATE);
        self.state[self.pos >> 3] ^= (domain_sep as u64) << ((self.pos & 7) << 3);
        let last = RATE - 1;
        self.state[last >> 3] ^= 0x80u64 << ((last & 7) << 3);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    /// Squeezes output bytes from a finalized sponge, permuting on block boundaries.
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        let lanes = RATE >> 3;
        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            if self.pos == 0 && out.len() >= RATE {
                let (head, rest) = out.split_at_mut(RATE);
                for (src, dst) in self.state[..lanes].iter().zip(head.chunks_exact_mut(8)) {
                    dst.copy_from_slice(&src.to_le_bytes());
                }
                out = rest;
                self.pos = RATE;
            } else {
                let take = core::cmp::min(RATE - self.pos, out.len());
                let (head, rest) = out.split_at_mut(take);
                let mut dst = head;
                if (self.pos & 7) == 0 {
                    let mut wc = dst.chunks_exact_mut(8);
                    for c in &mut wc {
                        c.copy_from_slice(&self.state[self.pos >> 3].to_le_bytes());
                        self.pos += 8;
                    }
                    dst = wc.into_remainder();
                }
                for b in dst {
                    *b = (self.state[self.pos >> 3] >> ((self.pos & 7) << 3)) as u8;
                    self.pos += 1;
                }
                out = rest;
            }
        }
    }
}

impl<const RATE: usize> Default for Sponge<RATE> {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl<const RATE: usize> Zeroize for Sponge<RATE> {
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.pos = 0;
    }
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) { self.zeroize(); }
}
