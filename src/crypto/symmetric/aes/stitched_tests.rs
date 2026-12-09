//! Differential parity tests for stitched 8-block AES-NI/VAES + H1..H8 PCLMULQDQ vs scalar.

#[cfg(target_arch = "x86_64")]
mod x86_stitched {
    use super::super::{
        aes_gcm_stitched::{aes256_gcm_open_stitched, aes256_gcm_seal_stitched},
        aes_gcm_vaes::{aes256_gcm_open_vaes, aes256_gcm_seal_vaes},
        aesni::{aes256_encrypt_block_aesni, expand_key_256_aesni},
        gcm::{hw_aes_gcm_supported, hw_vaes_gcm_supported, Aes256Gcm},
        ghash::Ghash,
        ghash_clmul_8x::{ghash_clmul_8x_tag, precompute_h_powers_8x},
        keysched::{aes256_encrypt_block, expand_key_256},
    };
    use crate::crypto::symmetric::AeadError;

    const LENS: &[usize] = &[0, 1, 15, 16, 64, 127, 128, 129, 255, 256, 257, 512, 1408, 4096];

    fn fill(buf: &mut [u8], seed: u8) {
        for (i, b) in buf.iter_mut().enumerate() { *b = seed.wrapping_add((i.wrapping_mul(37) ^ (i >> 2)) as u8); }
    }

    fn scalar_gcm_at_ctr(key: &[u8; 32], nonce: &[u8; 12], start: u32, aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        let rk = expand_key_256(key);
        let h = aes256_encrypt_block(rk.round_keys(), &[0u8; 16]);
        let mut ctr = start;
        for chunk in buf.chunks_mut(16) {
            let mut blk = [0u8; 16];
            blk[..12].copy_from_slice(nonce);
            blk[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
            let ks = aes256_encrypt_block(rk.round_keys(), &blk);
            for i in 0..chunk.len() { chunk[i] ^= ks[i]; }
        }
        let mut g = Ghash::new(h);
        g.update_padded(aad);
        g.update_padded(buf);
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((buf.len() as u64) * 8).to_be_bytes());
        g.update(&lens);
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[12..16].copy_from_slice(&start.wrapping_sub(1).to_be_bytes());
        let (s, ej0) = (g.finalize(), aes256_encrypt_block(rk.round_keys(), &j0));
        let mut tag = [0u8; 16];
        for i in 0..16 { tag[i] = s[i] ^ ej0[i]; }
        tag
    }

    #[test]
    fn test_ghash_8x_parity_all_lengths() {
        if !hw_aes_gcm_supported() { return; }
        let mut h = [0u8; 16];
        fill(&mut h, 0x5c);
        let (h_pow, h_mid) = unsafe { precompute_h_powers_8x(&h) };
        for &aad_len in &[0usize, 1, 15, 16, 64, 127, 128, 129, 257] {
            for &ct_len in &[0usize, 1, 15, 16, 64, 127, 128, 129, 255, 256, 257, 512, 1408] {
                let (mut aad, mut ct) = (vec![0u8; aad_len], vec![0u8; ct_len]);
                fill(&mut aad, 0x13); fill(&mut ct, 0x97);
                let mut g = Ghash::new(h);
                g.update_padded(&aad); g.update_padded(&ct);
                let mut lens = [0u8; 16];
                lens[..8].copy_from_slice(&((aad_len as u64) * 8).to_be_bytes());
                lens[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
                g.update(&lens);
                assert_eq!(unsafe { ghash_clmul_8x_tag(&h_pow, &h_mid, &aad, &ct) }, g.finalize());
            }
        }
    }

    #[test]
    fn test_stitched_8x_seal_open_parity_all_lengths() {
        if !hw_aes_gcm_supported() { return; }
        let mut key = [0u8; 32];
        fill(&mut key, 0x7a);
        let sw = Aes256Gcm::new_scalar(&key);
        let hw_xmm = unsafe { Aes256Gcm::new_aesni_8x(&key) };
        let hw_best = unsafe { Aes256Gcm::new_hw(&key) };
        let nonce = *b"\xde\xad\xbe\xef\xca\xfe\xba\xbe\x01\x23\x45\x67";
        let aad_lens = [0usize, 1, 15, 16, 20, 64, 127, 128, 129, 257];
        for (idx, &len) in LENS.iter().enumerate() {
            let (mut aad, mut pt) = (vec![0u8; aad_lens[idx % aad_lens.len()]], vec![0u8; len]);
            fill(&mut aad, (idx as u8).wrapping_mul(11)); fill(&mut pt, (idx as u8).wrapping_add(3));
            let mut ct_sw = pt.clone();
            let tag_sw = sw.seal_in_place(&nonce, &aad, &mut ct_sw);
            for (name, hw) in [("aesni-8x", &hw_xmm), ("hw-best", &hw_best)] {
                let mut ct_hw = pt.clone();
                let tag_hw = hw.seal_in_place(&nonce, &aad, &mut ct_hw);
                assert_eq!((&ct_hw, tag_hw), (&ct_sw, tag_sw), "{name} seal mismatch len={len}");
                hw.open_in_place(&nonce, &aad, &mut ct_hw, &tag_hw).unwrap();
                assert_eq!(ct_hw, pt, "{name} open mismatch len={len}");
            }
        }
    }

    #[test]
    fn test_stitched_8x_ctr32_wraparound() {
        if !hw_aes_gcm_supported() { return; }
        let mut key = [0u8; 32];
        fill(&mut key, 0xe1);
        let rk = unsafe { expand_key_256_aesni(&key) };
        let h = unsafe { aes256_encrypt_block_aesni(&rk, &[0u8; 16]) };
        let (h_pow, h_mid) = unsafe { precompute_h_powers_8x(&h) };
        let (nonce, aad) = (*b"\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0", b"ctr32-wrap-aad");
        for &start in &[0xffff_fffeu32, 0xffff_fff9, 0xffff_fff8, 0xffff_ffff] {
            for &len in &[16usize, 64, 128, 144, 256, 300] {
                let mut pt = vec![0u8; len];
                fill(&mut pt, (start as u8).wrapping_add(len as u8));
                let mut sw = pt.clone();
                let sw_tag = scalar_gcm_at_ctr(&key, &nonce, start, aad, &mut sw);
                let mut xmm = pt.clone();
                let xmm_tag = unsafe { aes256_gcm_seal_stitched(&rk, &h_pow, &h_mid, &nonce, start, aad, &mut xmm) };
                assert_eq!((&xmm, xmm_tag), (&sw, sw_tag), "xmm wrap start={start:#x} len={len}");
                unsafe { aes256_gcm_open_stitched(&rk, &h_pow, &h_mid, &nonce, start, aad, &mut xmm, &xmm_tag) }.unwrap();
                assert_eq!(xmm, pt);
                if hw_vaes_gcm_supported() {
                    let mut ymm = pt.clone();
                    let ymm_tag = unsafe { aes256_gcm_seal_vaes(&rk, &h_pow, &h_mid, &nonce, start, aad, &mut ymm) };
                    assert_eq!((&ymm, ymm_tag), (&sw, sw_tag), "vaes wrap start={start:#x} len={len}");
                    unsafe { aes256_gcm_open_vaes(&rk, &h_pow, &h_mid, &nonce, start, aad, &mut ymm, &ymm_tag) }.unwrap();
                    assert_eq!(ymm, pt);
                }
            }
        }
    }

    #[test]
    fn test_stitched_8x_tamper_zeroization() {
        if !hw_aes_gcm_supported() { return; }
        let mut key = [0u8; 32];
        fill(&mut key, 0x44);
        let (nonce, aad) = ([0x33u8; 12], b"authenticated-header");
        for hw in [unsafe { Aes256Gcm::new_aesni_8x(&key) }, unsafe { Aes256Gcm::new_hw(&key) }] {
            for &len in &[1usize, 15, 16, 64, 127, 128, 129, 255, 256, 257, 512, 1408, 4096] {
                let mut ct = vec![0xabu8; len];
                let tag = hw.seal_in_place(&nonce, aad, &mut ct);
                let mut bad_tag = tag; bad_tag[len % 16] ^= 0x01;
                let (mut b1, mut b2, mut b3) = (ct.clone(), ct.clone(), ct);
                b2[len / 2] ^= 0x80;
                assert_eq!(hw.open_in_place(&nonce, aad, &mut b1, &bad_tag), Err(AeadError::AuthFailed));
                assert_eq!(hw.open_in_place(&nonce, aad, &mut b2, &tag), Err(AeadError::AuthFailed));
                assert_eq!(hw.open_in_place(&nonce, b"authenticated-headeX", &mut b3, &tag), Err(AeadError::AuthFailed));
                assert!(b1.iter().chain(b2.iter()).chain(b3.iter()).all(|&b| b == 0));
            }
        }
    }
}
