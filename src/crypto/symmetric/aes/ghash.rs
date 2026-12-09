//! Constant-time GHASH universal hash over GF(2^128) (NIST SP 800-38D section 6.3).

use core::hint::black_box;
use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::lowlevel::bits::endian::{load_u128_be, store_u128_be};
use crate::lowlevel::memory::zeroize::Zeroize;

/// Reduction polynomial `11100001 || 0^120` for `x^128 + x^7 + x^2 + x + 1` in reflected form.
const GHASH_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

/// Constant-time branchless multiplication in GF(2^128) per NIST SP 800-38D Algorithm 1.
#[inline]
pub fn gf128_mul_u128(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    let mut i = 0u32;
    while i < 128 {
        let bit = black_box((x >> (127 - i)) & 1);
        let mask = 0u128.wrapping_sub(bit);
        z ^= v & mask;

        let lsb = black_box(v & 1);
        let r_mask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ (GHASH_R & r_mask);
        i += 1;
    }
    z
}

/// Multiplies two 16-byte blocks in the GCM GF(2^128) field in constant time.
#[inline]
pub fn gf128_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    let prod = gf128_mul_u128(load_u128_be(&x), load_u128_be(&y));
    let mut out = [0u8; 16];
    store_u128_be(&mut out, prod);
    out
}

/// Cache-line aligned constant-time GHASH authenticator state, zeroized on drop.
#[repr(C, align(64))]
pub struct Ghash {
    h: u128,
    y: u128,
    buf: [u8; 16],
    buf_len: usize,
}

impl Ghash {
    /// Initializes a new GHASH instance with hash subkey `H = AES_K(0^128)`.
    pub fn new(h: [u8; 16]) -> Self {
        Self {
            h: load_u128_be(&h),
            y: 0,
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    #[inline(always)]
    fn absorb_block(&mut self, block: &[u8]) {
        let x = load_u128_be(block);
        self.y = gf128_mul_u128(self.y ^ x, self.h);
    }

    /// Streams arbitrary bytes into GHASH; full 16-byte blocks are absorbed immediately.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let mut blk = self.buf;
                self.buf_len = 0;
                self.absorb_block(&blk);
                blk.zeroize();
            }
        }
        while data.len() >= 16 {
            self.absorb_block(&data[..16]);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Zero-pads any buffered partial block to 16 bytes and absorbs it immediately.
    pub fn pad_block(&mut self) {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            self.buf_len = 0;
            self.absorb_block(&blk);
            blk.zeroize();
        }
    }

    /// Feeds `data` into GHASH and zero-pads to a 16-byte boundary (for GCM AAD/ciphertext).
    pub fn update_padded(&mut self, data: &[u8]) {
        self.update(data);
        self.pad_block();
    }

    /// Pads any trailing partial block with zeros and returns the 16-byte GHASH digest.
    pub fn finalize(mut self) -> [u8; 16] {
        self.pad_block();
        let mut out = [0u8; 16];
        store_u128_be(&mut out, self.y);
        out
    }
}

impl Drop for Ghash {
    fn drop(&mut self) {
        unsafe {
            write_volatile(&mut self.h, 0);
            write_volatile(&mut self.y, 0);
        }
        self.buf.zeroize();
        self.buf_len = 0;
        compiler_fence(Ordering::SeqCst);
    }
}
