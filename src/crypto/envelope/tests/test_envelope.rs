//! Tests for Dual-PRF hybrid combiner and Cascaded Dual-AEAD tamper detection.

use crate::crypto::envelope::cascade::dual_aead::{open_into, seal_into, CASCADE_OVERHEAD};
use crate::crypto::envelope::cascade::header::{WireHeader, FLAG_PADDED, WIRE_HEADER_LEN};
use crate::crypto::envelope::cascade::nonce::derive_arx_nonce;
use crate::crypto::envelope::combiner::dual_prf::{combine_hybrid_secrets, MasterSecret};
use crate::crypto::envelope::combiner::session_keys::{derive_session_pair, Role};
use crate::crypto::envelope::combiner::transcript::Transcript;
use crate::crypto::envelope::EnvelopeError;
use crate::crypto::symmetric::chacha::aead as chacha_aead;

fn sample_master() -> MasterSecret {
    let mut tr = Transcript::default_v1();
    tr.absorb(b"client_hello", b"ch-payload-v1");
    tr.absorb(b"server_hello", b"sh-payload-v1");
    let (s3, b3) = tr.finalize_dual();
    let folded = Transcript::fold_dual(&s3, &b3);
    combine_hybrid_secrets(&[0x11; 32], &[0x22; 32], &[0x33; 32], &folded)
}

#[test]
fn test_dual_prf_combiner_sensitivity_and_determinism() {
    let mut t1 = Transcript::default_v1();
    t1.absorb(b"kex", b"transcript-bytes");
    let (s1, b1) = t1.clone().finalize_dual();
    let (s2, b2) = t1.finalize_dual();
    assert_eq!(s1, s2);
    assert_eq!(b1, b2);

    let tr = Transcript::fold_dual(&s1, &b1);
    let m_base = combine_hybrid_secrets(&[1; 32], &[2; 32], &[3; 32], &tr);
    let m_same = combine_hybrid_secrets(&[1; 32], &[2; 32], &[3; 32], &tr);
    assert_eq!(m_base, m_same);

    // Changing any single secret input (X25519, ML-KEM, PSK, or transcript) alters output.
    let mut x = [1u8; 32];
    x[0] ^= 1;
    assert_ne!(m_base, combine_hybrid_secrets(&x, &[2; 32], &[3; 32], &tr));

    let mut kem = [2u8; 32];
    kem[31] ^= 0x80;
    assert_ne!(m_base, combine_hybrid_secrets(&[1; 32], &kem, &[3; 32], &tr));

    let mut psk = [3u8; 32];
    psk[15] ^= 0x40;
    assert_ne!(m_base, combine_hybrid_secrets(&[1; 32], &[2; 32], &psk, &tr));

    let mut tr2 = tr;
    tr2[63] ^= 1;
    assert_ne!(m_base, combine_hybrid_secrets(&[1; 32], &[2; 32], &[3; 32], &tr2));
}

#[test]
fn test_cascaded_aead_roundtrip_and_outer_inner_tamper() {
    let master = sample_master();
    let (init_tx, _) = derive_session_pair(&master, Role::Initiator, 0);
    let (_, resp_rx) = derive_session_pair(&master, Role::Responder, 0);

    let pt = b"post-quantum defense-in-depth cascaded AEAD payload";
    let hdr = WireHeader::new(0, 42, FLAG_PADDED, 0);
    let mut frame = [0u8; 256];
    let frame_len = seal_into(&init_tx, &hdr, pt, &mut frame).unwrap();
    assert_eq!(frame_len, pt.len() + CASCADE_OVERHEAD);

    // Valid round-trip.
    let mut out = [0u8; 256];
    let (dec_hdr, dec_len) = open_into(&resp_rx, &frame[..frame_len], &mut out).unwrap();
    assert_eq!(dec_hdr, hdr);
    assert_eq!(&out[..dec_len], pt);

    // 1. Tamper outer Poly1305 tag -> fail-fast OuterAuthFailed.
    let mut bad_outer = frame[..frame_len].to_vec();
    bad_outer[frame_len - 1] ^= 0x01;
    assert_eq!(open_into(&resp_rx, &bad_outer, &mut out), Err(EnvelopeError::OuterAuthFailed));

    // 2. Tamper wire header AAD (flags) -> OuterAuthFailed.
    let mut bad_hdr = frame[..frame_len].to_vec();
    bad_hdr[1] ^= 0x80;
    assert_eq!(open_into(&resp_rx, &bad_hdr, &mut out), Err(EnvelopeError::OuterAuthFailed));

    // 3. Simulate compromised outer XChaCha20-Poly1305: decrypt outer layer, flip 1 bit
    //    of inner AES-256-GCM tag, re-seal valid outer tag -> caught as InnerAuthFailed!
    let mut forged = frame[..frame_len].to_vec();
    let arx_nonce = derive_arx_nonce(resp_rx.nonce_salt.as_bytes(), 0, 42).unwrap();
    let hdr_bytes = hdr.to_bytes();
    let outer_end = frame_len - 16;
    let mut outer_tag = [0u8; 16];
    outer_tag.copy_from_slice(&forged[outer_end..]);
    chacha_aead::open_in_place(
        resp_rx.arx_key.as_bytes(),
        &arx_nonce,
        &hdr_bytes,
        &mut forged[WIRE_HEADER_LEN..outer_end],
        &outer_tag,
    )
    .unwrap();
    forged[outer_end - 1] ^= 0x01;
    let new_tag = chacha_aead::seal_in_place(
        resp_rx.arx_key.as_bytes(),
        &arx_nonce,
        &hdr_bytes,
        &mut forged[WIRE_HEADER_LEN..outer_end],
    );
    forged[outer_end..].copy_from_slice(&new_tag);

    out.fill(0xAA);
    assert_eq!(open_into(&resp_rx, &forged, &mut out), Err(EnvelopeError::InnerAuthFailed));
    assert!(out[..pt.len()].iter().all(|&b| b == 0));
}
