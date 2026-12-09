//! Hardware AES-NI (x86_64 `aes,sse2`) AES-256 key schedule, block cipher, and 4-block CTR.

use core::arch::x86_64::{
    __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_aeskeygenassist_si128, _mm_loadu_si128,
    _mm_set_epi64x, _mm_shuffle_epi32, _mm_slli_si128, _mm_storeu_si128, _mm_xor_si128,
};

use crate::lowlevel::memory::zeroize::Zeroize;

#[inline]
#[target_feature(enable = "aes,sse2")]
unsafe fn expand_even(mut t1: __m128i, keygen: __m128i) -> __m128i {
    let kg = _mm_shuffle_epi32(keygen, 0xff);
    t1 = _mm_xor_si128(t1, _mm_slli_si128(t1, 4));
    t1 = _mm_xor_si128(t1, _mm_slli_si128(t1, 8));
    _mm_xor_si128(t1, kg)
}

#[inline]
#[target_feature(enable = "aes,sse2")]
unsafe fn expand_odd(mut t3: __m128i, t1: __m128i) -> __m128i {
    let kg = _mm_shuffle_epi32(_mm_aeskeygenassist_si128(t1, 0x00), 0xaa);
    t3 = _mm_xor_si128(t3, _mm_slli_si128(t3, 4));
    t3 = _mm_xor_si128(t3, _mm_slli_si128(t3, 8));
    _mm_xor_si128(t3, kg)
}

/// Expands a 256-bit key into 15 round keys in natural AES byte order via AES-NI (`aes,sse2`).
#[target_feature(enable = "aes,sse2")]
pub unsafe fn expand_key_256_aesni(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut rk = [[0u8; 16]; 15];
    let mut t1 = _mm_loadu_si128(key.as_ptr() as *const __m128i);
    let mut t3 = _mm_loadu_si128(key.as_ptr().add(16) as *const __m128i);
    _mm_storeu_si128(rk[0].as_mut_ptr() as *mut __m128i, t1);
    _mm_storeu_si128(rk[1].as_mut_ptr() as *mut __m128i, t3);

    macro_rules! pair {
        ($even:expr, $odd:expr, $rcon:literal) => {
            t1 = expand_even(t1, _mm_aeskeygenassist_si128(t3, $rcon));
            _mm_storeu_si128(rk[$even].as_mut_ptr() as *mut __m128i, t1);
            t3 = expand_odd(t3, t1);
            _mm_storeu_si128(rk[$odd].as_mut_ptr() as *mut __m128i, t3);
        };
    }
    pair!(2, 3, 0x01);
    pair!(4, 5, 0x02);
    pair!(6, 7, 0x04);
    pair!(8, 9, 0x08);
    pair!(10, 11, 0x10);
    pair!(12, 13, 0x20);
    t1 = expand_even(t1, _mm_aeskeygenassist_si128(t3, 0x40));
    _mm_storeu_si128(rk[14].as_mut_ptr() as *mut __m128i, t1);
    rk
}

#[inline]
#[target_feature(enable = "aes,sse2")]
unsafe fn encrypt_one(rk: &[[u8; 16]; 15], mut s: __m128i) -> __m128i {
    s = _mm_xor_si128(s, _mm_loadu_si128(rk[0].as_ptr() as *const __m128i));
    let mut r = 1usize;
    while r < 14 {
        s = _mm_aesenc_si128(s, _mm_loadu_si128(rk[r].as_ptr() as *const __m128i));
        r += 1;
    }
    _mm_aesenclast_si128(s, _mm_loadu_si128(rk[14].as_ptr() as *const __m128i))
}

/// Encrypts a single 16-byte block with AES-256 using hardware AES-NI (`aes,sse2`).
#[target_feature(enable = "aes,sse2")]
pub unsafe fn aes256_encrypt_block_aesni(rk: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    let out_v = encrypt_one(rk, _mm_loadu_si128(input.as_ptr() as *const __m128i));
    let mut out = [0u8; 16];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, out_v);
    out
}

#[inline]
#[target_feature(enable = "sse2")]
unsafe fn ctr_block(iv_lo: i64, iv_w2: u64, ctr: u32) -> __m128i {
    _mm_set_epi64x((iv_w2 | ((ctr.swap_bytes() as u64) << 32)) as i64, iv_lo)
}

#[inline]
#[target_feature(enable = "sse2")]
unsafe fn xor_store_16(p: *mut u8, ks: __m128i) {
    let cur = _mm_loadu_si128(p as *const __m128i);
    _mm_storeu_si128(p as *mut __m128i, _mm_xor_si128(cur, ks));
}

/// 4-block pipelined AES-256-CTR (32-bit big-endian `inc32`) XOR in-place via AES-NI (`aes,sse2`).
#[target_feature(enable = "aes,sse2")]
pub unsafe fn aes256_ctr32_xor_aesni(
    rk: &[[u8; 16]; 15],
    iv12: &[u8; 12],
    counter_start: u32,
    buf: &mut [u8],
) {
    let iv_lo = i64::from_le_bytes([
        iv12[0], iv12[1], iv12[2], iv12[3], iv12[4], iv12[5], iv12[6], iv12[7],
    ]);
    let iv_w2 = u32::from_le_bytes([iv12[8], iv12[9], iv12[10], iv12[11]]) as u64;
    let rk0 = _mm_loadu_si128(rk[0].as_ptr() as *const __m128i);
    let rk14 = _mm_loadu_si128(rk[14].as_ptr() as *const __m128i);
    let (ptr, len) = (buf.as_mut_ptr(), buf.len());
    let (mut off, mut ctr) = (0usize, counter_start);

    while off + 64 <= len {
        let mut b0 = _mm_xor_si128(ctr_block(iv_lo, iv_w2, ctr), rk0);
        let mut b1 = _mm_xor_si128(ctr_block(iv_lo, iv_w2, ctr.wrapping_add(1)), rk0);
        let mut b2 = _mm_xor_si128(ctr_block(iv_lo, iv_w2, ctr.wrapping_add(2)), rk0);
        let mut b3 = _mm_xor_si128(ctr_block(iv_lo, iv_w2, ctr.wrapping_add(3)), rk0);
        ctr = ctr.wrapping_add(4);
        let mut r = 1usize;
        while r < 14 {
            let k = _mm_loadu_si128(rk[r].as_ptr() as *const __m128i);
            b0 = _mm_aesenc_si128(b0, k);
            b1 = _mm_aesenc_si128(b1, k);
            b2 = _mm_aesenc_si128(b2, k);
            b3 = _mm_aesenc_si128(b3, k);
            r += 1;
        }
        let p = ptr.add(off);
        xor_store_16(p, _mm_aesenclast_si128(b0, rk14));
        xor_store_16(p.add(16), _mm_aesenclast_si128(b1, rk14));
        xor_store_16(p.add(32), _mm_aesenclast_si128(b2, rk14));
        xor_store_16(p.add(48), _mm_aesenclast_si128(b3, rk14));
        off += 64;
    }
    while off + 16 <= len {
        xor_store_16(ptr.add(off), encrypt_one(rk, ctr_block(iv_lo, iv_w2, ctr)));
        ctr = ctr.wrapping_add(1);
        off += 16;
    }
    if off < len {
        let mut ks = [0u8; 16];
        let v = encrypt_one(rk, ctr_block(iv_lo, iv_w2, ctr));
        _mm_storeu_si128(ks.as_mut_ptr() as *mut __m128i, v);
        for i in 0..(len - off) {
            buf[off + i] ^= ks[i];
        }
        ks.zeroize();
    }
}
