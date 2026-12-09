//! FIPS 203 Algorithm 7 (`SampleNTT`): 1-way and 4-way SHAKE128 uniform rejection sampling
//! with runtime AVX2 vectorization and bit-exact scalar fallback.

use crate::crypto::hash::keccak::shake::Shake128;
use crate::crypto::hash::keccak::shake_x4::Shake128X4;

use super::super::params::{K, N, Q};
use super::super::poly::Poly;
use super::super::polyvec::PolyVec;

/// SHAKE128 sponge rate in bytes (`168 = 56 * 3`, exact multiple of 3-byte triplets).
pub(crate) const SHAKE128_RATE: usize = 168;

/// Portable scalar branchless rejection sampling of one 168-byte SHAKE128 block.
#[inline]
pub(crate) fn rej_uniform_block_scalar(
    coeffs: &mut [i16; N],
    mut c: usize,
    block: &[u8; SHAKE128_RATE],
) -> usize {
    let q_u16 = Q as u16;
    let mut pos = 0usize;
    while pos + 3 <= SHAKE128_RATE && c <= N - 2 {
        let (c0, c1, c2) = (block[pos] as u16, block[pos + 1] as u16, block[pos + 2] as u16);
        pos += 3;
        let (d1, d2) = (c0 | ((c1 & 0x0F) << 8), (c1 >> 4) | (c2 << 4));
        coeffs[c & 0xFF] = d1 as i16;
        c += (d1 < q_u16) as usize;
        coeffs[c & 0xFF] = d2 as i16;
        c += (d2 < q_u16) as usize;
    }
    while pos + 3 <= SHAKE128_RATE && c < N {
        let (c0, c1, c2) = (block[pos] as u16, block[pos + 1] as u16, block[pos + 2] as u16);
        pos += 3;
        let (d1, d2) = (c0 | ((c1 & 0x0F) << 8), (c1 >> 4) | (c2 << 4));
        if d1 < q_u16 { coeffs[c] = d1 as i16; c += 1; }
        if d2 < q_u16 && c < N { coeffs[c] = d2 as i16; c += 1; }
    }
    c
}

/// FIPS 203 Algorithm 7 (`SampleNTT`): rejection-samples 256 NTT-domain coefficients in `[0, q-1]`.
pub fn sample_ntt(rho: &[u8; 32], b0: u8, b1: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[b0, b1]);
    xof.finalize_xof();

    let mut poly = Poly::zero();
    let mut block = [0u8; SHAKE128_RATE];
    let mut count = 0usize;
    #[cfg(target_arch = "x86_64")]
    let use_avx2 = crate::lowlevel::arch::cpu_features().avx2;

    while count < N {
        xof.squeeze(&mut block);
        #[cfg(target_arch = "x86_64")]
        if use_avx2 {
            count = unsafe { super::super::avx2::rej_uniform_block_avx2(&mut poly.0, count, &block) };
            continue;
        }
        count = rej_uniform_block_scalar(&mut poly.0, count, &block);
    }
    poly
}

/// 4-way parallel `SampleNTT` writing directly into a caller-owned `PolyVec` buffer.
pub(crate) fn sample_ntt_x4_into(rho: &[u8; 32], coords: [(u8, u8); K], out: &mut PolyVec) {
    let mut inputs = [[0u8; 34]; K];
    for lane in 0..K {
        inputs[lane][..32].copy_from_slice(rho);
        inputs[lane][32] = coords[lane].0;
        inputs[lane][33] = coords[lane].1;
    }
    let mut xof = Shake128X4::absorb_fixed::<34>(&inputs);
    let mut blocks = [[0u8; SHAKE128_RATE]; K];
    let mut counts = [0usize; K];
    #[cfg(target_arch = "x86_64")]
    let use_avx2 = crate::lowlevel::arch::cpu_features().avx2;

    while counts[0] < N || counts[1] < N || counts[2] < N || counts[3] < N {
        xof.squeeze_blocks(&mut blocks);
        #[cfg(target_arch = "x86_64")]
        if use_avx2 {
            unsafe { super::super::avx2::rej_uniform_x4_avx2(out, &mut counts, &blocks) };
            continue;
        }
        for lane in 0..K {
            if counts[lane] < N {
                counts[lane] = rej_uniform_block_scalar(&mut out.0[lane].0, counts[lane], &blocks[lane]);
            }
        }
    }
}

/// 4-way parallel FIPS 203 `SampleNTT`: samples a full `K = 4` matrix row simultaneously.
pub fn sample_ntt_x4(rho: &[u8; 32], coords: [(u8, u8); K]) -> PolyVec {
    let mut out = PolyVec::zero();
    sample_ntt_x4_into(rho, coords, &mut out);
    out
}
