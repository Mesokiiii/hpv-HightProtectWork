//! Hardware AES-NI + PCLMULQDQ vs constant-time bitsliced scalar bit-for-byte parity tests.

use super::gcm::Aes256Gcm;
use crate::lowlevel::memory::zeroize::Zeroize;

fn fill_pattern(buf: &mut [u8], seed: u8) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 3)) as u8);
    }
}

#[test]
fn test_aes256_gcm_zeroize_clears_state() {
    let mut key = [0u8; 32];
    fill_pattern(&mut key, 0x5a);
    let mut gcm = Aes256Gcm::new(&key);
    assert!(!gcm.is_zeroed());
    gcm.zeroize();
    assert!(gcm.is_zeroed());
}

#[cfg(target_arch = "x86_64")]
mod x86_hw {
    use super::fill_pattern;
    use super::super::{
        aesni::{aes256_ctr32_xor_aesni, aes256_encrypt_block_aesni, expand_key_256_aesni},
        gcm::{hw_aes_gcm_supported, Aes256Gcm},
        gcm_scalar::rk_to_bytes,
        ghash::{gf128_mul, Ghash},
        ghash_clmul::{clmul_gf128_mul, ghash_clmul_tag, precompute_h_powers},
        keysched::{aes256_encrypt_block, expand_key_256},
    };
    use crate::crypto::symmetric::AeadError;
    use crate::lowlevel::arch::cpu_features;

    #[test]
    fn test_aesni_keysched_and_block_parity() {
        let f = cpu_features();
        if !(f.sse2 && f.aesni) { return; }
        let mut k1 = [0u8; 32];
        for (i, b) in k1.iter_mut().enumerate() { *b = i as u8; }
        let mut k2 = [0u8; 32];
        fill_pattern(&mut k2, 0xa5);
        let pts = [[0u8; 16], [0xff; 16], *b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff"];
        for key in [k1, k2] {
            let rk_sw = expand_key_256(&key);
            let rk_hw = unsafe { expand_key_256_aesni(&key) };
            assert_eq!(rk_hw, rk_to_bytes(rk_sw.round_keys()));
            for pt in pts {
                assert_eq!(unsafe { aes256_encrypt_block_aesni(&rk_hw, &pt) }, aes256_encrypt_block(rk_sw.round_keys(), &pt));
            }
        }
    }

    #[test]
    fn test_aesni_ctr32_wrap_and_lengths() {
        let f = cpu_features();
        if !(f.sse2 && f.aesni) { return; }
        let mut key = [0u8; 32];
        fill_pattern(&mut key, 0x33);
        let rk_sw = expand_key_256(&key);
        let rk_hw = unsafe { expand_key_256_aesni(&key) };
        let iv = *b"\xca\xfe\xba\xbe\xfa\xce\xdb\xad\xde\xca\xf8\x88";

        for &len in &[0usize, 1, 15, 16, 17, 63, 64, 65, 128] {
            let mut hw = vec![0u8; len];
            fill_pattern(&mut hw, 0x77);
            let mut sw = hw.clone();
            let start = 0xffff_fffeu32;
            unsafe { aes256_ctr32_xor_aesni(&rk_hw, &iv, start, &mut hw) };
            let mut ctr = start;
            for chunk in sw.chunks_mut(16) {
                let mut blk = [0u8; 16];
                blk[..12].copy_from_slice(&iv);
                blk[12..16].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
                let ks = aes256_encrypt_block(rk_sw.round_keys(), &blk);
                for i in 0..chunk.len() { chunk[i] ^= ks[i]; }
            }
            assert_eq!(hw, sw, "CTR32 wrap mismatch len={len}");
        }
    }

    #[test]
    fn test_clmul_gf128_mul_and_tag_parity() {
        if !hw_aes_gcm_supported() { return; }
        let one = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let x1 = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let x127 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
        let (mut r1, mut r2) = ([0u8; 16], [0u8; 16]);
        fill_pattern(&mut r1, 0x19);
        fill_pattern(&mut r2, 0xe3);
        for (a, b) in [([0u8; 16], r1), (one, one), (x127, x1), (x127, x127), ([0xff; 16], [0xff; 16]), (r1, r2)] {
            assert_eq!(unsafe { clmul_gf128_mul(a, b) }, gf128_mul(a, b));
        }
        let h_pow = unsafe { precompute_h_powers(&r1) };
        for &aad_len in &[0usize, 1, 16, 20, 64, 65] {
            for &ct_len in &[0usize, 1, 15, 16, 17, 63, 64, 65, 128] {
                let (mut aad, mut ct) = (vec![0u8; aad_len], vec![0u8; ct_len]);
                fill_pattern(&mut aad, 0x41);
                fill_pattern(&mut ct, 0x82);
                let mut g = Ghash::new(r1);
                g.update_padded(&aad);
                g.update_padded(&ct);
                let mut lens = [0u8; 16];
                lens[..8].copy_from_slice(&((aad_len as u64) * 8).to_be_bytes());
                lens[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
                g.update(&lens);
                assert_eq!(unsafe { ghash_clmul_tag(&h_pow, &aad, &ct) }, g.finalize());
            }
        }
    }

    #[test]
    fn test_gcm_hw_vs_scalar_parity_all_lengths() {
        if !hw_aes_gcm_supported() { return; }
        let mut key = [0u8; 32];
        fill_pattern(&mut key, 0x2b);
        let hw = unsafe { Aes256Gcm::new_hw(&key) };
        let sw = Aes256Gcm::new_scalar(&key);
        let nonce = *b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
        let aad_lens = [0usize, 1, 20, 65];
        for (idx, &len) in [0usize, 1, 15, 16, 17, 63, 64, 65, 128, 1408, 4096].iter().enumerate() {
            let mut aad = vec![0u8; aad_lens[idx % aad_lens.len()]];
            let mut pt = vec![0u8; len];
            fill_pattern(&mut aad, (idx as u8).wrapping_mul(13));
            fill_pattern(&mut pt, (idx as u8).wrapping_add(7));
            let (mut ct_hw, mut ct_sw) = (pt.clone(), pt.clone());
            let tag_hw = hw.seal_in_place(&nonce, &aad, &mut ct_hw);
            let tag_sw = sw.seal_in_place(&nonce, &aad, &mut ct_sw);
            assert_eq!(ct_hw, ct_sw, "CT mismatch len={len}");
            assert_eq!(tag_hw, tag_sw, "tag mismatch len={len}");
            hw.open_in_place(&nonce, &aad, &mut ct_sw, &tag_hw).unwrap();
            sw.open_in_place(&nonce, &aad, &mut ct_hw, &tag_sw).unwrap();
            assert_eq!(ct_sw, pt);
            assert_eq!(ct_hw, pt);
        }
        let mut bad = vec![0xabu8; 1408];
        let mut tag = hw.seal_in_place(&nonce, b"hdr", &mut bad);
        tag[15] ^= 0x80;
        assert_eq!(hw.open_in_place(&nonce, b"hdr", &mut bad, &tag), Err(AeadError::AuthFailed));
        assert!(bad.iter().all(|&b| b == 0));
    }
}
