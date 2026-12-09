//! Tests for zero-copy cascaded AEAD, exact-size buffers, jumbo frames, and precomputed keys.

use crate::crypto::envelope::cascade::dual_aead::{open_into, seal_into, CASCADE_OVERHEAD};
use crate::crypto::envelope::cascade::header::WireHeader;
use crate::crypto::envelope::cascade::nonce::{
    derive_arx_nonce, derive_both_nonces, derive_spn_nonce,
};
use crate::crypto::envelope::combiner::dual_prf::combine_hybrid_secrets;
use crate::crypto::envelope::combiner::session_keys::{derive_session_pair, Role};
use crate::crypto::envelope::padding::frame::{select_bucket, MAX_BUCKET_PAYLOAD};
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;
use crate::lowlevel::memory::Zeroize;

fn test_master() -> crate::crypto::envelope::MasterSecret {
    combine_hybrid_secrets(&[0x31; 32], &[0x42; 32], &[0x53; 32], &[0x64; 64])
}

#[test]
fn test_zero_copy_exact_buffers_and_jumbo_frames() {
    let master = test_master();
    let (tx, _) = derive_session_pair(&master, Role::Initiator, 7);
    let (_, rx) = derive_session_pair(&master, Role::Responder, 7);

    let lengths = [0usize, 1, 15, 16, 63, 64, 65, 127, 128, 256, 1406, 1408, 4096];
    for (idx, &len) in lengths.iter().enumerate() {
        let pt: Vec<u8> = (0..len).map(|i| ((i * 31 + idx) & 0xFF) as u8).collect();
        let hdr = WireHeader::new(7, idx as u64, 0, 0);
        let mut frame = vec![0u8; len + CASCADE_OVERHEAD];
        let written = seal_into(&tx, &hdr, &pt, &mut frame).unwrap();
        assert_eq!(written, frame.len());

        // Exact-size output buffer (zero slack bytes beyond `pt_len`).
        let mut out = vec![0xCCu8; len];
        let (dec_hdr, dec_len) = open_into(&rx, &frame, &mut out).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_len, len);
        assert_eq!(out, pt);

        // Tampered outer tag MUST fail fast WITHOUT modifying `out`.
        let mut tampered = frame.clone();
        tampered[written - 1] ^= 0x80;
        let mut sentinel = vec![0xCCu8; len];
        assert_eq!(open_into(&rx, &tampered, &mut sentinel), Err(EnvelopeError::OuterAuthFailed));
        assert!(sentinel.iter().all(|&b| b == 0xCC));
    }
}

#[test]
fn test_padded_in_place_and_exact_tunnel_rx_plain() {
    let master = test_master();
    let mut client = RatchetChannel::new_initiator(&master, 10);
    let mut server = RatchetChannel::new_responder(&master, 10);
    let entropy = [0x5Au8; 64];

    for &len in &[0usize, 17, 254, 255, 510, 511, 1022, 1023, MAX_BUCKET_PAYLOAD] {
        let pt: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
        let bucket = select_bucket(len).unwrap();
        let mut wire = vec![0u8; bucket + CASCADE_OVERHEAD];

        // 1. Large `out` exercises in-place `unpad_in_place` fast path and wipes tail.
        let n = client.seal_padded(&pt, 0, &entropy, &mut wire).unwrap();
        assert_eq!(n, bucket + CASCADE_OVERHEAD);
        let mut large_out = [0xEEu8; 1600];
        let (_, m) = server.open_padded(&wire[..n], &mut large_out).unwrap();
        assert_eq!(m, len);
        assert_eq!(&large_out[..m], pt.as_slice());
        assert!(large_out[m..bucket].iter().all(|&b| b == 0));

        // 2. Tunnel-sized `MAX_BUCKET_PAYLOAD` (1406B) exercises fallback on 1408B bucket.
        let n2 = client.seal_padded(&pt, 0, &entropy, &mut wire).unwrap();
        let mut rx_plain = [0u8; MAX_BUCKET_PAYLOAD];
        let (_, m2) = server.open_padded(&wire[..n2], &mut rx_plain).unwrap();
        assert_eq!(m2, len);
        assert_eq!(&rx_plain[..m2], pt.as_slice());

        // 3. Exact payload-sized `out` exercises right-sized stack bucket fallback.
        let n3 = client.seal_padded(&pt, 0, &entropy, &mut wire).unwrap();
        let mut exact_out = vec![0u8; len];
        let (_, m3) = server.open_padded(&wire[..n3], &mut exact_out).unwrap();
        assert_eq!(m3, len);
        assert_eq!(exact_out, pt);
    }

    // Unpadded frame passed to `open_padded` is rejected and output wiped.
    let mut raw_wire = [0u8; 512];
    let raw_len = client.seal(&[0xABu8; 256], 0, &mut raw_wire).unwrap();
    let mut out = [0xDDu8; 512];
    assert_eq!(server.open_padded(&raw_wire[..raw_len], &mut out), Err(EnvelopeError::InvalidPadding));
    assert!(out[..256].iter().all(|&b| b == 0));
}

#[test]
fn test_swar_nonce_consistency_and_directional_keys_zeroize() {
    let salt = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76];
    let epoch = 0xDEAD_BEEF_CAFE_BABEu64;
    let seq = 0x0000_0000_1234_5678u64;

    let (spn_both, arx_both) = derive_both_nonces(&salt, epoch, seq).unwrap();
    assert_eq!(spn_both, derive_spn_nonce(&salt, epoch, seq).unwrap());
    assert_eq!(arx_both, derive_arx_nonce(&salt, epoch, seq).unwrap());

    // Verify byte-for-byte against canonical scalar definition.
    let ep = epoch.to_le_bytes();
    let sq = seq.to_le_bytes();
    for i in 0..8 {
        assert_eq!(arx_both[i], ep[i] ^ salt[i]);
    }
    for i in 0..4 {
        assert_eq!(spn_both[i], ep[i] ^ salt[i]);
    }
    for i in 0..8 {
        assert_eq!(spn_both[4 + i], sq[i] ^ salt[4 + i]);
    }

    let master = test_master();
    let (mut keys, _) = derive_session_pair(&master, Role::Initiator, 42);
    let dbg_str = format!("{:?}", keys);
    assert!(dbg_str.contains("[REDACTED]"));
    keys.zeroize();
    assert_eq!(keys.epoch, 0);
    assert_eq!(keys.arx_key.as_bytes(), &[0u8; 32]);
    assert_eq!(keys.spn_key.as_bytes(), &[0u8; 32]);
    assert_eq!(keys.nonce_salt.as_bytes(), &[0u8; 12]);
}
