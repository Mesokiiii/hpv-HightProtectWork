//! Constant-time Poly1305 authenticator (RFC 8439) with 4-block parallel acceleration.

use super::poly1305_x4::{
    carry_reduce, compute_powers, mul_acc, process_blocks_x4, PolyPower, HIBIT, MASK42, MASK44,
};
use crate::lowlevel::bits::endian::{load_u64_le, store_u64_le};
use crate::lowlevel::memory::zeroize::Zeroize;

/// Cache-line aligned constant-time Poly1305 MAC state (radix-2^44/44/42, zeroized on drop).
#[repr(C, align(64))]
pub struct Poly1305 {
    h: [u64; 3],
    pad: [u64; 2],
    buf: [u8; 16],
    buf_len: usize,
    powers: [PolyPower; 4],
    powers_ready: bool,
}

impl Poly1305 {
    /// Initializes Poly1305 from a 32-byte one-time key `(r || s)` with RFC 8439 clamping.
    pub fn new(key: &[u8; 32]) -> Self {
        let t0 = load_u64_le(&key[0..8]) & 0x0fff_fffc_0fff_ffff;
        let t1 = load_u64_le(&key[8..16]) & 0x0fff_fffc_0fff_fffc;
        let r = [t0 & MASK44, ((t0 >> 44) | (t1 << 20)) & MASK44, (t1 >> 24) & MASK42];
        Self {
            h: [0u64; 3],
            pad: [load_u64_le(&key[16..24]), load_u64_le(&key[24..32])],
            buf: [0u8; 16],
            buf_len: 0,
            powers: [PolyPower::from_r(r), PolyPower::ZERO, PolyPower::ZERO, PolyPower::ZERO],
            powers_ready: false,
        }
    }

    #[inline(always)]
    fn process_blocks_1x(&mut self, mut data: &[u8], hibit: u64) {
        let [mut h0, mut h1, mut h2] = self.h;
        let p1 = &self.powers[0];
        while data.len() >= 16 {
            let (lo, hi) = (load_u64_le(&data[0..8]), load_u64_le(&data[8..16]));
            h0 += lo & MASK44;
            h1 += ((lo >> 44) | (hi << 20)) & MASK44;
            h2 += (hi >> 24) | hibit;
            let (mut d0, mut d1, mut d2) = (0u128, 0u128, 0u128);
            mul_acc(h0, h1, h2, p1, &mut d0, &mut d1, &mut d2);
            [h0, h1, h2] = carry_reduce(d0, d1, d2);
            data = &data[16..];
        }
        self.h = [h0, h1, h2];
    }

    /// Feeds arbitrary message bytes into the Poly1305 accumulator (4-block fast path >= 64B).
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let mut blk = self.buf;
                self.buf_len = 0;
                self.process_blocks_1x(&blk, HIBIT);
                blk.zeroize();
            }
        }
        if data.len() >= 64 {
            if !self.powers_ready {
                compute_powers(&mut self.powers);
                self.powers_ready = true;
            }
            let full64 = data.len() & !63;
            process_blocks_x4(&mut self.h, &self.powers, &data[..full64]);
            data = &data[full64..];
        }
        if data.len() >= 16 {
            let full16 = data.len() & !15;
            self.process_blocks_1x(&data[..full16], HIBIT);
            data = &data[full16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Pads any buffered partial block with zeros to a 16-byte boundary (RFC 8439 AEAD helper).
    #[inline]
    pub(super) fn pad16(&mut self) {
        if self.buf_len != 0 {
            self.buf[self.buf_len..16].fill(0);
            let mut blk = self.buf;
            self.buf_len = 0;
            self.process_blocks_1x(&blk, HIBIT);
            blk.zeroize();
        }
    }

    /// Pure 1-block scalar Poly1305 reference oracle (for differential 4-block parity tests).
    #[cfg(test)]
    pub(crate) fn mac_1x_oracle(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
        let (mut mac, full) = (Self::new(key), data.len() & !15);
        if full > 0 { mac.process_blocks_1x(&data[..full], HIBIT); }
        let rem = data.len() - full;
        if rem > 0 { mac.buf[..rem].copy_from_slice(&data[full..]); mac.buf_len = rem; }
        mac.finalize()
    }

    /// Finalizes the accumulator mod (2^130 - 5), adds `s` mod 2^128, and returns the 16-byte tag.
    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.buf_len = 0;
            self.process_blocks_1x(&blk, 0);
            blk.zeroize();
        }
        let [mut h0, mut h1, mut h2] = self.h;
        let mut c = h1 >> 44; h1 &= MASK44; h2 += c;
        c = h2 >> 42; h2 &= MASK42; h0 += c * 5;
        c = h0 >> 44; h0 &= MASK44; h1 += c;
        c = h1 >> 44; h1 &= MASK44; h2 += c;

        let mut g0 = h0.wrapping_add(5); c = g0 >> 44; g0 &= MASK44;
        let mut g1 = h1.wrapping_add(c); c = g1 >> 44; g1 &= MASK44;
        let g2 = h2.wrapping_add(c).wrapping_sub(1u64 << 42);
        let mask = (g2 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask); h1 = (h1 & !mask) | (g1 & mask); h2 = (h2 & !mask) | (g2 & mask);

        let f0 = ((h0 | (h1 << 44)) as u128) + (self.pad[0] as u128);
        let f1 = (((h1 >> 20) | (h2 << 24)) as u128) + (self.pad[1] as u128) + (f0 >> 64);
        let mut tag = [0u8; 16];
        store_u64_le(&mut tag[0..8], f0 as u64); store_u64_le(&mut tag[8..16], f1 as u64);
        tag
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.h.zeroize(); self.pad.zeroize(); self.buf.zeroize(); self.buf_len = 0;
        self.powers[0].zeroize_power();
        if self.powers_ready {
            for p in &mut self.powers[1..4] { p.zeroize_power(); }
            self.powers_ready = false;
        }
    }
}
