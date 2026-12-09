//! Fused AVX2 `vpmaddwd` rank-4 pointwise NTT accumulation (`K = 4`) with 32-bit
//! accumulation, single Montgomery reduction, and optional secret-vector precomputation.
//!
//! Bit-identical to `PolyVec::pointwise_acc_scalar` while cutting multiplications by ~2x
//! and eliminating all de-interleave/re-interleave shuffles on hot matrix-vector products.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_blend_epi16, _mm256_loadu_si256, _mm256_madd_epi16,
    _mm256_mullo_epi16, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_setzero_si256,
    _mm256_shuffle_epi8, _mm256_srli_epi32, _mm256_storeu_si256, _mm256_sub_epi32,
};
use core::mem::MaybeUninit;

use super::super::params::{BARRETT_V, K, N, Q, QINV};
use super::super::poly::Poly;
use super::super::polyvec::PolyVec;
use super::codec_tables::{load_u8x32, ACC_Z, ACC_Z_QINV, SWAP16_SHUF};
use super::{barrett_vec, fqmul_precomp, load_tbl};

/// Montgomery-reduces `(sum0, sum1)` (each 8 x `i32`), interleaves `[r0_i, r1_i]`, and applies
/// centered Barrett reduction into `[-1664, 1664]`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn mont_reduce_barrett(
    sum0: __m256i,
    sum1: __m256i,
    v_q: __m256i,
    v_qinv: __m256i,
    v_q32: __m256i,
    v_b: __m256i,
    v_512: __m256i,
) -> __m256i {
    let t0 = _mm256_mullo_epi16(sum0, v_qinv);
    let t1 = _mm256_mullo_epi16(sum1, v_qinv);
    let r0 = _mm256_sub_epi32(sum0, _mm256_madd_epi16(t0, v_q32));
    let r1 = _mm256_sub_epi32(sum1, _mm256_madd_epi16(t1, v_q32));
    let packed = _mm256_blend_epi16(_mm256_srli_epi32(r0, 16), r1, 0xAA);
    barrett_vec(packed, v_q, v_b, v_512)
}

/// Fused AVX2 inner product `sum_{k=0..4} basemul(a[k], b[k])` followed by centered Barrett
/// reduction, writing into an uninitialized `Poly` (zero stack memset).
#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_pointwise_acc_avx2(a: &PolyVec, b: &PolyVec) -> Poly {
    let v_q = _mm256_set1_epi16(Q);
    let v_qinv = _mm256_set1_epi16(QINV);
    let v_q32 = _mm256_set1_epi32(Q as i32);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let swap = load_u8x32(&SWAP16_SHUF);

    let mut out = MaybeUninit::<Poly>::uninit();
    let rp = core::ptr::addr_of_mut!((*out.as_mut_ptr()).0).cast::<i16>();

    for c in 0..16usize {
        let o = 16 * c;
        let z = load_tbl(&ACC_Z[c]);
        let zq = load_tbl(&ACC_Z_QINV[c]);
        let mut sum0 = _mm256_setzero_si256();
        let mut sum1 = _mm256_setzero_si256();

        for k in 0..K {
            let va = _mm256_loadu_si256(a.0[k].0.as_ptr().add(o) as *const __m256i);
            let vb = _mm256_loadu_si256(b.0[k].0.as_ptr().add(o) as *const __m256i);
            let vb_mod = _mm256_blend_epi16(vb, fqmul_precomp(vb, z, zq, v_q), 0xAA);
            let vb_swp = _mm256_shuffle_epi8(vb, swap);
            sum0 = _mm256_add_epi32(sum0, _mm256_madd_epi16(va, vb_mod));
            sum1 = _mm256_add_epi32(sum1, _mm256_madd_epi16(va, vb_swp));
        }

        let res = mont_reduce_barrett(sum0, sum1, v_q, v_qinv, v_q32, v_b, v_512);
        _mm256_storeu_si256(rp.add(o) as *mut __m256i, res);
    }

    out.assume_init()
}

/// Precomputes `(b_mod, b_swap)` for a reused NTT vector (`s` in KeyGen, `y` in Encrypt),
/// amortizing zeta multiplication and pair swapping across all 4–5 matrix rows (zero memset).
#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_precomp_b_avx2(b: &PolyVec) -> (PolyVec, PolyVec) {
    let v_q = _mm256_set1_epi16(Q);
    let swap = load_u8x32(&SWAP16_SHUF);
    let mut b_mod = MaybeUninit::<PolyVec>::uninit();
    let mut b_swap = MaybeUninit::<PolyVec>::uninit();
    let m_base = core::ptr::addr_of_mut!((*b_mod.as_mut_ptr()).0).cast::<Poly>();
    let s_base = core::ptr::addr_of_mut!((*b_swap.as_mut_ptr()).0).cast::<Poly>();

    for k in 0..K {
        let bp = b.0[k].0.as_ptr();
        let mp = core::ptr::addr_of_mut!((*m_base.add(k)).0).cast::<i16>();
        let sp = core::ptr::addr_of_mut!((*s_base.add(k)).0).cast::<i16>();
        for c in 0..16usize {
            let o = 16 * c;
            let vb = _mm256_loadu_si256(bp.add(o) as *const __m256i);
            let z = load_tbl(&ACC_Z[c]);
            let zq = load_tbl(&ACC_Z_QINV[c]);
            let vm = _mm256_blend_epi16(vb, fqmul_precomp(vb, z, zq, v_q), 0xAA);
            let vs = _mm256_shuffle_epi8(vb, swap);
            _mm256_storeu_si256(mp.add(o) as *mut __m256i, vm);
            _mm256_storeu_si256(sp.add(o) as *mut __m256i, vs);
        }
    }
    (b_mod.assume_init(), b_swap.assume_init())
}

/// Ultra-tight inner product using precomputed `(b_mod, b_swap)`: pure `vpmaddwd` + `vpaddd`
/// across all `K = 4` polynomials with zero per-row zeta multiplications or shuffles.
#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_pointwise_acc_precomp_avx2(
    a: &PolyVec,
    b_mod: &PolyVec,
    b_swap: &PolyVec,
    out: &mut [i16; N],
) {
    let v_q = _mm256_set1_epi16(Q);
    let v_qinv = _mm256_set1_epi16(QINV);
    let v_q32 = _mm256_set1_epi32(Q as i32);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let rp = out.as_mut_ptr();

    for c in 0..16usize {
        let o = 16 * c;
        let a0 = _mm256_loadu_si256(a.0[0].0.as_ptr().add(o) as *const __m256i);
        let mut s0 = _mm256_madd_epi16(a0, _mm256_loadu_si256(b_mod.0[0].0.as_ptr().add(o) as *const __m256i));
        let mut s1 = _mm256_madd_epi16(a0, _mm256_loadu_si256(b_swap.0[0].0.as_ptr().add(o) as *const __m256i));

        for k in 1..K {
            let ak = _mm256_loadu_si256(a.0[k].0.as_ptr().add(o) as *const __m256i);
            let bm = _mm256_loadu_si256(b_mod.0[k].0.as_ptr().add(o) as *const __m256i);
            let bs = _mm256_loadu_si256(b_swap.0[k].0.as_ptr().add(o) as *const __m256i);
            s0 = _mm256_add_epi32(s0, _mm256_madd_epi16(ak, bm));
            s1 = _mm256_add_epi32(s1, _mm256_madd_epi16(ak, bs));
        }

        let res = mont_reduce_barrett(s0, s1, v_q, v_qinv, v_q32, v_b, v_512);
        _mm256_storeu_si256(rp.add(o) as *mut __m256i, res);
    }
}
