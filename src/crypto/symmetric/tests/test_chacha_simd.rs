//! Differential SIMD parity tests for AVX2/SSSE3 ChaCha20, HChaCha20, fused OTK, and `open_split`.

use crate::crypto::symmetric::chacha::aead::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, open_in_place, open_split,
    seal_in_place,
};
use crate::crypto::symmetric::chacha::core::{
    chacha20_block, chacha20_block_scalar, chacha20_otk, chacha20_otk_and_xor, chacha20_xor,
    chacha20_xor_scalar, hchacha20, hchacha20_scalar,
};
use crate::crypto::symmetric::AeadError;

const TEST_LENS: [usize; 21] = [
    0, 1, 63, 64, 65, 127, 128, 129, 192, 193, 255, 256, 257, 384, 447, 448, 511, 512, 513, 1408,
    4096,
];

fn sample_payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect()
}

#[test]
fn test_hchacha20_and_1x_block_simd_scalar_parity() {
    for round in 0u8..8 {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(round * 13));
        let n16: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ round.wrapping_mul(7));
        let n12: [u8; 12] = core::array::from_fn(|i| n16[i + 4]);
        let (exp_h, exp_b0) = (hchacha20_scalar(&key, &n16), chacha20_block_scalar(&key, 0, &n12));
        assert_eq!(hchacha20(&key, &n16), exp_h, "hchacha20 dispatch mismatch r={round}");
        assert_eq!(&chacha20_otk(&key, &n12)[..], &exp_b0[..32], "otk dispatch mismatch r={round}");

        #[cfg(target_arch = "x86_64")]
        {
            use crate::crypto::symmetric::chacha::simd_1x;
            let sse = crate::lowlevel::arch::has_ssse3();
            if sse {
                assert_eq!(unsafe { simd_1x::hchacha20_ssse3(&key, &n16) }, exp_h);
                assert_eq!(&unsafe { simd_1x::chacha20_otk_ssse3(&key, &n12) }[..], &exp_b0[..32]);
            }
            if crate::lowlevel::arch::cpu_features().avx2 && sse {
                assert_eq!(unsafe { simd_1x::hchacha20_avx2(&key, &n16) }, exp_h);
                assert_eq!(&unsafe { simd_1x::chacha20_otk_avx2(&key, &n12) }[..], &exp_b0[..32]);
            }
        }
        for &ctr in &[0u32, 1, 7, 0x7fff_ffff, 0xffff_fffe, 0xffff_ffff] {
            let exp_b = chacha20_block_scalar(&key, ctr, &n12);
            assert_eq!(chacha20_block(&key, ctr, &n12), exp_b);
            #[cfg(target_arch = "x86_64")]
            {
                use crate::crypto::symmetric::chacha::simd_1x;
                let sse = crate::lowlevel::arch::has_ssse3();
                if sse { assert_eq!(unsafe { simd_1x::chacha20_block_ssse3(&key, ctr, &n12) }, exp_b); }
                if crate::lowlevel::arch::cpu_features().avx2 && sse {
                    assert_eq!(unsafe { simd_1x::chacha20_block_avx2(&key, ctr, &n12) }, exp_b);
                }
            }
        }
    }
}

#[test]
fn test_chacha20_simd_xor_parity_all_lengths_and_wraparound() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(5));
    for &ctr in &[0u32, 1, 7, 0xffff_fffc, 0xffff_fffe, 0xffff_ffff] {
        for &len in &TEST_LENS {
            let src = sample_payload(len);
            let (mut expected, mut dispatched) = (src.clone(), src.clone());
            chacha20_xor_scalar(&key, &nonce, ctr, &mut expected);
            chacha20_xor(&key, &nonce, ctr, &mut dispatched);
            assert_eq!(dispatched, expected, "dispatch mismatch len={len} ctr={ctr:#x}");

            #[cfg(target_arch = "x86_64")]
            {
                let sse = crate::lowlevel::arch::has_ssse3();
                if crate::lowlevel::arch::cpu_features().avx2 && sse {
                    let mut avx = src.clone();
                    unsafe { crate::crypto::symmetric::chacha::avx2::chacha20_xor_avx2(&key, &nonce, ctr, &mut avx) };
                    assert_eq!(avx, expected, "avx2 mismatch len={len} ctr={ctr:#x}");
                }
                if sse {
                    let mut s = src.clone();
                    unsafe { crate::crypto::symmetric::chacha::sse2::chacha20_xor_ssse3(&key, &nonce, ctr, &mut s) };
                    assert_eq!(s, expected, "ssse3 mismatch len={len} ctr={ctr:#x}");
                }
            }
        }
    }
}

#[test]
fn test_chacha20_fused_otk_and_aead_parity() {
    let key: [u8; 32] = core::array::from_fn(|i| (i as u8) ^ 0x5a);
    let nonce12: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_add(0x30));
    let block0 = chacha20_block_scalar(&key, 0, &nonce12);
    let expected_otk = &block0[..32];

    for &len in &TEST_LENS {
        let src = sample_payload(len);
        let (mut expected_ct, mut disp_buf) = (src.clone(), src.clone());
        chacha20_xor_scalar(&key, &nonce12, 1, &mut expected_ct);
        assert_eq!(&chacha20_otk_and_xor(&key, &nonce12, &mut disp_buf)[..], expected_otk);
        assert_eq!(disp_buf, expected_ct, "ct dispatch mismatch len={len}");

        #[cfg(target_arch = "x86_64")]
        {
            let sse = crate::lowlevel::arch::has_ssse3();
            if crate::lowlevel::arch::cpu_features().avx2 && sse {
                let mut b = src.clone();
                let o = unsafe { crate::crypto::symmetric::chacha::avx2::chacha20_otk_and_xor_avx2(&key, &nonce12, &mut b) };
                assert_eq!((&o[..], &b[..]), (expected_otk, &expected_ct[..]));
            }
            if sse {
                let mut b = src.clone();
                let o = unsafe { crate::crypto::symmetric::chacha::sse2::chacha20_otk_and_xor_ssse3(&key, &nonce12, &mut b) };
                assert_eq!((&o[..], &b[..]), (expected_otk, &expected_ct[..]));
            }
        }

        let mut aead_buf = src.clone();
        let tag = chacha20_poly1305_seal_in_place(&key, &nonce12, b"aad-hdr", &mut aead_buf);
        assert_eq!(aead_buf, expected_ct);
        chacha20_poly1305_open_in_place(&key, &nonce12, b"aad-hdr", &mut aead_buf, &tag).unwrap();
        assert_eq!(aead_buf, src);
    }
}

#[test]
fn test_xchacha_open_split_parity_and_tamper() {
    let (key, nonce, aad) = ([0x99u8; 32], [0x44u8; 24], b"wire-header-16b!");
    for &body_len in &[0usize, 1, 63, 64, 65, 256, 512, 1408, 1409] {
        let mut plain = sample_payload(body_len + 16);
        let orig = plain.clone();
        let tag = seal_in_place(&key, &nonce, aad, &mut plain);
        let (mut out_body, mut out_tail) = (vec![0xeeu8; body_len], [0xddu8; 16]);
        open_split(&key, &nonce, aad, &plain, &tag, &mut out_body, &mut out_tail).unwrap();
        assert_eq!((&out_body[..], &out_tail[..]), (&orig[..body_len], &orig[body_len..]));

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let (mut u_body, mut u_tail) = (vec![0xaau8; body_len], [0xbbu8; 16]);
        assert_eq!(open_split(&key, &nonce, aad, &plain, &bad_tag, &mut u_body, &mut u_tail), Err(AeadError::AuthFailed));
        assert!(u_body.iter().all(|&b| b == 0xaa) && u_tail == [0xbbu8; 16]);

        let mut roundtrip = plain;
        open_in_place(&key, &nonce, aad, &mut roundtrip, &tag).unwrap();
        assert_eq!(roundtrip, orig);
    }
}
