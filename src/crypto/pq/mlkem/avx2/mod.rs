//! AVX2 16-lane `i16` SIMD kernels for ML-KEM-1024 NTT, basemul, sampling, and codecs.
//!
//! All functions require `avx2` (verified via `crate::lowlevel::arch::cpu_features().avx2`)
//! and produce bit-for-bit identical results to the portable scalar FIPS 203 code.

pub mod acc_avx2;
pub mod basemul_avx2;
pub mod cbd_avx2;
pub mod codec_avx2;
pub mod codec_d11_avx2;
pub mod codec_tables;
pub mod indcpa_avx2;
pub mod inv_ntt_avx2;
pub mod msg_avx2;
pub mod ntt_avx2;
pub mod pack12_avx2;
pub mod poly_avx2;
pub mod polyvec_avx2;
pub mod rej_avx2;
pub mod tables;

use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_and_si256, _mm256_castps_si256, _mm256_castsi256_ps,
    _mm256_load_si256, _mm256_mulhi_epi16, _mm256_mullo_epi16, _mm256_shuffle_ps,
    _mm256_srai_epi16, _mm256_sub_epi16,
};
use tables::Aligned16;

#[allow(unused_imports)]
pub use acc_avx2::{
    polyvec_pointwise_acc_avx2, polyvec_pointwise_acc_precomp_avx2, polyvec_precomp_b_avx2,
};
pub use basemul_avx2::poly_basemul_avx2;
#[allow(unused_imports)]
pub use cbd_avx2::sample_poly_cbd2_avx2;
pub(crate) use cbd_avx2::{sample_cbd2_vec_avx2, sample_poly_cbd2_avx2_ptr};
#[allow(unused_imports)]
pub use codec_avx2::{
    poly_compress_d11_avx2, poly_compress_d5_avx2, poly_decompress_d11_avx2,
    poly_decompress_d5_avx2, poly_from_msg_avx2, poly_to_msg_avx2,
};
pub(crate) use codec_avx2::poly_decompress_d5_avx2_ptr;
pub(crate) use codec_d11_avx2::poly_decompress_d11_avx2_ptr;
pub use indcpa_avx2::{kpke_decrypt_tail_avx2, kpke_encrypt_rows_avx2, kpke_keygen_rows_avx2};
#[allow(unused_imports)]
pub use inv_ntt_avx2::{inv_ntt_avx2, inv_ntt_tomont_avx2, inv_ntt_tomont_lazy_avx2};
pub(crate) use msg_avx2::poly_from_msg_avx2_ptr;
pub use ntt_avx2::ntt_avx2;
#[allow(unused_imports)]
pub use pack12_avx2::{
    poly_from_bytes_12_avx2, poly_from_bytes_12_checked_avx2, poly_to_bytes_12_avx2,
};
pub(crate) use pack12_avx2::{poly_from_bytes_12_avx2_ptr, poly_from_bytes_12_checked_avx2_ptr};
pub use poly_avx2::{
    poly_add_avx2, poly_barrett_reduce_avx2, poly_csubq_avx2, poly_sub_avx2, poly_tomont_avx2,
};
pub use polyvec_avx2::{
    polyvec_compress_d11_avx2, polyvec_decompress_d11_avx2, polyvec_from_bytes_12_avx2,
    polyvec_from_bytes_12_checked_avx2, polyvec_inv_ntt_avx2, polyvec_ntt_avx2,
    polyvec_to_bytes_12_avx2,
};
pub use rej_avx2::rej_uniform_block_avx2;
pub(crate) use rej_avx2::rej_uniform_x4_avx2;

/// 16-lane Montgomery multiply `a * b * 2^-16 (mod q)` using precomputed `b_qinv = b * QINV`.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn fqmul_precomp(a: __m256i, b: __m256i, b_qinv: __m256i, v_q: __m256i) -> __m256i {
    let t = _mm256_mullo_epi16(a, b_qinv);
    _mm256_sub_epi16(_mm256_mulhi_epi16(a, b), _mm256_mulhi_epi16(t, v_q))
}

/// 16-lane general Montgomery multiply `a * b * 2^-16 (mod q)`.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn fqmul_vec(a: __m256i, b: __m256i, v_q: __m256i, v_qinv: __m256i) -> __m256i {
    let lo = _mm256_mullo_epi16(a, b);
    let t = _mm256_mullo_epi16(lo, v_qinv);
    _mm256_sub_epi16(_mm256_mulhi_epi16(a, b), _mm256_mulhi_epi16(t, v_q))
}

/// 16-lane centered Barrett reduction into `[-1664, 1664]` (exact for all 65,536 `i16` values).
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn barrett_vec(a: __m256i, v_q: __m256i, v_b: __m256i, v_512: __m256i) -> __m256i {
    let t = _mm256_srai_epi16(_mm256_add_epi16(_mm256_mulhi_epi16(a, v_b), v_512), 10);
    _mm256_sub_epi16(a, _mm256_mullo_epi16(t, v_q))
}

/// 16-lane canonical reduction of ANY `i16` into `[0, q-1]`: `r = barrett(a); r + ((r >> 15) & Q)`.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn barrett_canon_vec(a: __m256i, v_q: __m256i, v_b: __m256i, v_512: __m256i) -> __m256i {
    let r = barrett_vec(a, v_q, v_b, v_512);
    _mm256_add_epi16(r, _mm256_and_si256(_mm256_srai_epi16(r, 15), v_q))
}

/// 16-lane branchless canonical reduction into `[0, q-1]` for `a in [-q, 2q - 1]`.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn csubq_vec(a: __m256i, v_q: __m256i) -> __m256i {
    let pos = _mm256_add_epi16(a, _mm256_and_si256(_mm256_srai_epi16(a, 15), v_q));
    let sub = _mm256_sub_epi16(pos, v_q);
    _mm256_add_epi16(sub, _mm256_and_si256(_mm256_srai_epi16(sub, 15), v_q))
}

/// Extracts even/odd 32-bit dword pairs from `(a, b)` within each 128-bit lane.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn shuf32_even_odd(a: __m256i, b: __m256i) -> (__m256i, __m256i) {
    let (fa, fb) = (_mm256_castsi256_ps(a), _mm256_castsi256_ps(b));
    (
        _mm256_castps_si256(_mm256_shuffle_ps(fa, fb, 0x88)),
        _mm256_castps_si256(_mm256_shuffle_ps(fa, fb, 0xDD)),
    )
}

/// Aligned 256-bit load of a precomputed 16-lane `i16` constant table entry.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn load_tbl(t: &Aligned16) -> __m256i {
    _mm256_load_si256(t.0.as_ptr() as *const __m256i)
}
