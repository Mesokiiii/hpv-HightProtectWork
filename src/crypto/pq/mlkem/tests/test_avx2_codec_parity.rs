//! Bit-exact differential parity tests for AVX2 ML-KEM-1024 `cbd2`, `compress_d5/d11`,
//! `decompress_d5/d11`, `from_msg`/`to_msg`, and `pack12` (encode/decode/checked).

#[cfg(target_arch = "x86_64")]
use super::super::avx2::{
    poly_compress_d11_avx2, poly_compress_d5_avx2, poly_decompress_d11_avx2,
    poly_decompress_d5_avx2, poly_from_bytes_12_avx2, poly_from_bytes_12_checked_avx2,
    poly_from_msg_avx2, poly_to_bytes_12_avx2, poly_to_msg_avx2, sample_poly_cbd2_avx2,
};
#[cfg(target_arch = "x86_64")]
use super::super::codec::{
    d11::{poly_compress_d11_scalar, poly_decompress_d11_scalar},
    d12::{poly_from_bytes_12_checked_scalar, poly_from_bytes_12_scalar, poly_to_bytes_12_scalar},
    d5::{poly_compress_d5_scalar, poly_decompress_d5_scalar},
    msg::{poly_from_msg_scalar, poly_to_msg_scalar},
};
#[cfg(target_arch = "x86_64")]
use super::super::params::{N, POLY_BYTES, POLY_COMP_D11_BYTES, POLY_COMP_D5_BYTES, Q};
#[cfg(target_arch = "x86_64")]
use super::super::poly::Poly;
#[cfg(target_arch = "x86_64")]
use super::super::sample::sample_poly_cbd2_scalar;

#[cfg(target_arch = "x86_64")]
#[test]
fn test_avx2_cbd2_and_compress_all_65536_i16_parity() {
    if !crate::lowlevel::arch::cpu_features().avx2 { return; }

    for pat in 0u8..20 {
        let buf: [u8; 128] = core::array::from_fn(|i| match pat {
            0 => 0x00, 1 => 0xFF, 2 => 0x55, 3 => 0xAA,
            _ => ((i as u8).wrapping_mul(37)).wrapping_add(pat.wrapping_mul(53)),
        });
        let mut avx = [0i16; N];
        unsafe { sample_poly_cbd2_avx2(&buf, &mut avx) };
        assert_eq!(avx, sample_poly_cbd2_scalar(&buf).0, "cbd2_avx2 mismatch {pat}");
    }

    // Exhaustive over ALL 65,536 i16 inputs for d5, d11, d12 encode, and to_msg!
    for chunk in 0..256i32 {
        let mut p = Poly::zero();
        for j in 0..N { p.0[j] = (i16::MIN as i32 + chunk * 256 + j as i32) as i16; }

        let (mut a5, mut s5) = ([0u8; POLY_COMP_D5_BYTES], [0u8; POLY_COMP_D5_BYTES]);
        unsafe { poly_compress_d5_avx2(&p.0, &mut a5) };
        poly_compress_d5_scalar(&p, &mut s5);
        assert_eq!(a5, s5, "compress_d5 mismatch chunk {chunk}");

        let (mut a11, mut s11) = ([0u8; POLY_COMP_D11_BYTES], [0u8; POLY_COMP_D11_BYTES]);
        unsafe { poly_compress_d11_avx2(&p.0, &mut a11) };
        poly_compress_d11_scalar(&p, &mut s11);
        assert_eq!(a11, s11, "compress_d11 mismatch chunk {chunk}");

        let (mut a12, mut s12) = ([0u8; POLY_BYTES], [0u8; POLY_BYTES]);
        unsafe { poly_to_bytes_12_avx2(&p.0, &mut a12) };
        poly_to_bytes_12_scalar(&p, &mut s12);
        assert_eq!(a12, s12, "to_bytes_12 mismatch chunk {chunk}");

        assert_eq!(unsafe { poly_to_msg_avx2(&p.0) }, poly_to_msg_scalar(&p));
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn test_avx2_decompress_d5_d11_msg_and_pack12_checked_parity() {
    if !crate::lowlevel::arch::cpu_features().avx2 { return; }

    for pat in 0u8..12 {
        let f = |i: usize| match pat {
            0 => 0x00, 1 => 0xFF, 2 => 0x55, 3 => 0xAA,
            _ => ((i as u8).wrapping_mul(71)).wrapping_add(pat.wrapping_mul(43)),
        };
        let b5: [u8; POLY_COMP_D5_BYTES] = core::array::from_fn(f);
        let mut d5 = [0i16; N];
        unsafe { poly_decompress_d5_avx2(&b5, &mut d5) };
        assert_eq!(d5, poly_decompress_d5_scalar(&b5).0, "decompress_d5 mismatch {pat}");

        let b11: [u8; POLY_COMP_D11_BYTES] = core::array::from_fn(f);
        let mut d11 = [0i16; N];
        unsafe { poly_decompress_d11_avx2(&b11, &mut d11) };
        assert_eq!(d11, poly_decompress_d11_scalar(&b11).0, "decompress_d11 mismatch {pat}");

        let msg: [u8; 32] = core::array::from_fn(|i| if pat < 8 { 1u8 << pat } else { f(i) });
        let mut dm = [0i16; N];
        unsafe { poly_from_msg_avx2(&msg, &mut dm) };
        assert_eq!(dm, poly_from_msg_scalar(&msg).0, "from_msg mismatch {pat}");

        let raw12: [u8; POLY_BYTES] = core::array::from_fn(f);
        let mut u12 = [0i16; N];
        unsafe { poly_from_bytes_12_avx2(&raw12, &mut u12) };
        assert_eq!(u12, poly_from_bytes_12_scalar(&raw12).0, "from_bytes_12 mismatch {pat}");
    }

    // Checked 12-bit decode: accept all == Q-1, reject Q at every boundary lane.
    let max_valid = Poly([Q - 1; N]);
    let mut enc = [0u8; POLY_BYTES];
    poly_to_bytes_12_scalar(&max_valid, &mut enc);
    let mut out = [0i16; N];
    assert!(unsafe { poly_from_bytes_12_checked_avx2(&enc, &mut out) });
    assert_eq!(out, max_valid.0);

    for &bad_pos in &[0usize, 1, 14, 15, 16, 127, 240, 254, 255] {
        let mut bad_enc = enc;
        let pair = bad_pos / 2;
        if bad_pos % 2 == 0 {
            bad_enc[3 * pair] = (Q & 0xFF) as u8;
            bad_enc[3 * pair + 1] = (bad_enc[3 * pair + 1] & 0xF0) | ((Q >> 8) as u8);
        } else {
            bad_enc[3 * pair + 1] = (bad_enc[3 * pair + 1] & 0x0F) | (((Q & 0x0F) as u8) << 4);
            bad_enc[3 * pair + 2] = (Q >> 4) as u8;
        }
        assert!(poly_from_bytes_12_checked_scalar(&bad_enc).is_none());
        assert!(!unsafe { poly_from_bytes_12_checked_avx2(&bad_enc, &mut out) });
    }
}
