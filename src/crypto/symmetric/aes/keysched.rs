//! Constant-time AES-256 key schedule (14 rounds -> 15 round keys) and block encryption.

use super::sbox::{sub_bytes_ct, sub_word_ct};
use crate::lowlevel::bits::endian::load_u32_be;
use crate::lowlevel::memory::zeroize::Zeroize;

/// Cache-line aligned expanded AES-256 round keys (`[[u32; 4]; 15]`), zeroized on drop.
#[repr(C, align(64))]
pub struct Aes256RoundKeys {
    rk: [[u32; 4]; 15],
}

impl Aes256RoundKeys {
    /// Expands a 256-bit key into 15 round keys per FIPS 197 section 5.2 (constant-time).
    pub fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 60];
        let mut i = 0usize;
        while i < 8 {
            w[i] = load_u32_be(&key[i * 4..i * 4 + 4]);
            i += 1;
        }

        let mut rcon = 0x0100_0000u32;
        while i < 60 {
            let mut temp = w[i - 1];
            if (i & 7) == 0 {
                temp = sub_word_ct(temp.rotate_left(8)) ^ rcon;
                rcon <<= 1;
            } else if (i & 7) == 4 {
                temp = sub_word_ct(temp);
            }
            w[i] = w[i - 8] ^ temp;
            i += 1;
        }

        let mut rk = [[0u32; 4]; 15];
        let mut r = 0usize;
        while r < 15 {
            rk[r] = [w[r * 4], w[r * 4 + 1], w[r * 4 + 2], w[r * 4 + 3]];
            r += 1;
        }
        w.zeroize();
        Self { rk }
    }

    /// Returns a reference to the 15 expanded 128-bit round keys.
    #[inline(always)]
    pub fn round_keys(&self) -> &[[u32; 4]; 15] {
        &self.rk
    }
}

impl Zeroize for Aes256RoundKeys {
    fn zeroize(&mut self) {
        for row in &mut self.rk {
            row.zeroize();
        }
    }
}

impl Drop for Aes256RoundKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Expands a 256-bit key into an [`Aes256RoundKeys`] schedule.
#[inline]
pub fn expand_key_256(key: &[u8; 32]) -> Aes256RoundKeys {
    Aes256RoundKeys::new(key)
}

#[inline(always)]
fn add_round_key(state: &mut [u8; 16], rk: &[u32; 4]) {
    let mut c = 0usize;
    while c < 4 {
        let kb = rk[c].to_be_bytes();
        let base = c * 4;
        state[base] ^= kb[0];
        state[base + 1] ^= kb[1];
        state[base + 2] ^= kb[2];
        state[base + 3] ^= kb[3];
        c += 1;
    }
}

#[inline(always)]
fn shift_rows(s: &mut [u8; 16]) {
    // Row 1: left by 1
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    // Row 2: left by 2
    s.swap(2, 10);
    s.swap(6, 14);
    // Row 3: left by 3 (right by 1)
    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

#[inline(always)]
fn xtime(b: u8) -> u8 {
    let hi = (b >> 7).wrapping_neg() & 0x1b;
    (b << 1) ^ hi
}

#[inline(always)]
fn mix_columns(s: &mut [u8; 16]) {
    let mut c = 0usize;
    while c < 4 {
        let i = c * 4;
        let (s0, s1, s2, s3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        let t = s0 ^ s1 ^ s2 ^ s3;
        s[i] = s0 ^ t ^ xtime(s0 ^ s1);
        s[i + 1] = s1 ^ t ^ xtime(s1 ^ s2);
        s[i + 2] = s2 ^ t ^ xtime(s2 ^ s3);
        s[i + 3] = s3 ^ t ^ xtime(s3 ^ s0);
        c += 1;
    }
}

/// Encrypts a single 16-byte block with AES-256 in constant time (FIPS 197 section 5.1).
pub fn aes256_encrypt_block(rk: &[[u32; 4]; 15], input: &[u8; 16]) -> [u8; 16] {
    let mut state = *input;
    add_round_key(&mut state, &rk[0]);

    let mut round = 1usize;
    while round < 14 {
        sub_bytes_ct(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, &rk[round]);
        round += 1;
    }

    sub_bytes_ct(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &rk[14]);
    state
}
