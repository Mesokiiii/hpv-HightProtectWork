//! Tests for RatchetChannel anti-replay window, epoch policy, forward secrecy, and auto-rekey.

use crate::crypto::envelope::cascade::dual_aead::CASCADE_OVERHEAD;
use crate::crypto::envelope::cascade::header::{FLAG_MORE_FRAGMENTS, FLAG_REKEY};
use crate::crypto::envelope::combiner::dual_prf::combine_hybrid_secrets;
use crate::crypto::envelope::combiner::transcript::Transcript;
use crate::crypto::envelope::ratchet::epoch::{should_rekey, MAX_PACKETS_PER_EPOCH, MAX_SECS_PER_EPOCH};
use crate::crypto::envelope::ratchet::rekey::ratchet_step;
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;
use crate::lowlevel::memory::SecretBuf;

fn make_pair() -> (RatchetChannel, RatchetChannel) {
    let mut tr = Transcript::default_v1();
    tr.absorb(b"test", b"ratchet-pair");
    let digest = tr.finalize_folded();
    let master = combine_hybrid_secrets(&[0xA1; 32], &[0xB2; 32], &[0xC3; 32], &digest);
    (
        RatchetChannel::new_initiator(&master, 1_000),
        RatchetChannel::new_responder(&master, 1_000),
    )
}

#[test]
fn test_anti_replay_duplicates_reordering_and_spoof_resistance() {
    let (mut client, mut server) = make_pair();
    let mut f0 = [0u8; 512];
    let mut f1 = [0u8; 512];
    let mut f2 = [0u8; 512];
    let l0 = client.seal(b"msg-0", 0, &mut f0).unwrap();
    let l1 = client.seal(b"msg-1", 0, &mut f1).unwrap();
    let l2 = client.seal(b"msg-2", 0, &mut f2).unwrap();

    // Deliver out-of-order: seq 2, then seq 0, then seq 1.
    let mut out = [0u8; 512];
    let (_, n2) = server.open(&f2[..l2], &mut out).unwrap();
    assert_eq!(&out[..n2], b"msg-2");

    // Spoofed frame with huge sequence number MUST fail auth and NOT advance replay window!
    let mut spoof = f2[..l2].to_vec();
    spoof[8..16].copy_from_slice(&999_999u64.to_le_bytes());
    assert_eq!(server.open(&spoof, &mut out), Err(EnvelopeError::OuterAuthFailed));

    // Legitimate older packets seq 0 and seq 1 still accepted.
    let (_, n0) = server.open(&f0[..l0], &mut out).unwrap();
    assert_eq!(&out[..n0], b"msg-0");
    let (_, n1) = server.open(&f1[..l1], &mut out).unwrap();
    assert_eq!(&out[..n1], b"msg-1");

    // Duplicate replay rejected immediately in O(1).
    assert_eq!(server.open(&f1[..l1], &mut out), Err(EnvelopeError::ReplayDetected));
    assert_eq!(server.open(&f0[..l0], &mut out), Err(EnvelopeError::ReplayDetected));

    // Advance sequence by 70 packets, then verify seq 0 is rejected as too old.
    let mut tmp = [0u8; 512];
    for _ in 0..70 {
        let len = client.seal(b"advance", 0, &mut tmp).unwrap();
        let _ = server.open(&tmp[..len], &mut out).unwrap();
    }
    assert_eq!(server.open(&f0[..l0], &mut out), Err(EnvelopeError::ReplayDetected));
}

#[test]
fn test_epoch_policy_and_forward_secret_ratchet() {
    assert!(!should_rekey(MAX_PACKETS_PER_EPOCH - 1, MAX_SECS_PER_EPOCH - 1));
    assert!(should_rekey(MAX_PACKETS_PER_EPOCH, 0));
    assert!(should_rekey(0, MAX_SECS_PER_EPOCH));

    let (mut client, mut server) = make_pair();
    assert!(!client.should_rekey(1_299));
    assert!(client.should_rekey(1_300));

    // Capture an epoch-0 ciphertext before rekeying.
    let mut old_frame = [0u8; 512];
    let old_len = client.seal(b"epoch-0-secret", 0, &mut old_frame).unwrap();

    // Perform coordinated PCS ratchet with fresh ML-KEM-1024 shared secret.
    let fresh_kem = [0xEEu8; 32];
    assert_eq!(client.rekey(Some(&fresh_kem), 1_300), 1);
    assert_eq!(server.rekey(Some(&fresh_kem), 1_300), 1);

    // Forward secrecy: epoch-0 ciphertext cannot be opened under epoch-1 keys.
    let mut out = [0u8; 512];
    assert_eq!(server.open(&old_frame[..old_len], &mut out), Err(EnvelopeError::EpochMismatch));

    // Epoch-1 bidirectional traffic succeeds with padded constant-size buckets.
    let mut padded_frame = [0u8; 1600];
    let flen = client
        .seal_padded(b"epoch-1-pcs-data", FLAG_MORE_FRAGMENTS, &[0x99; 8], &mut padded_frame)
        .unwrap();
    assert_eq!(flen, 256 + CASCADE_OVERHEAD);
    let (hdr, plen) = server.open_padded(&padded_frame[..flen], &mut out).unwrap();
    assert!(hdr.has_flag(FLAG_MORE_FRAGMENTS));
    assert_eq!(&out[..plen], b"epoch-1-pcs-data");
}

#[test]
fn test_auto_rx_ratchet_spoof_proof_and_chain_step() {
    // Standalone chain ratchet zeroizes previous chain key and mixes optional KEM secret.
    let mut ck_a = SecretBuf::new([0x42; 32]);
    let mut ck_b = SecretBuf::new([0x42; 32]);
    let m_sym = ratchet_step(&mut ck_a, None);
    let m_pcs = ratchet_step(&mut ck_b, Some(&[0x77; 32]));
    assert_ne!(m_sym, m_pcs);
    assert_ne!(ck_a.as_bytes(), &[0x42; 32]);

    // Asymmetric TX rekey + spoof-proof automatic RX ratchet on FLAG_REKEY.
    let (mut client, mut server) = make_pair();
    let mut frame = [0u8; 1600];
    let mut out = [0u8; 1600];

    client.rekey_tx(None, 1_305);
    assert_eq!(client.tx_epoch(), 1);
    assert_eq!(server.rx_epoch(), 0);

    let len = client.seal_padded(b"rekey-hello", FLAG_REKEY, &[], &mut frame).unwrap();

    // Tampered FLAG_REKEY packet MUST fail auth and MUST NOT advance server RX epoch!
    let mut forged = frame[..len].to_vec();
    forged[len - 1] ^= 0xFF;
    assert_eq!(server.open_padded(&forged, &mut out), Err(EnvelopeError::OuterAuthFailed));
    assert_eq!(server.rx_epoch(), 0);

    // Authentic FLAG_REKEY packet advances server RX cleanly to epoch 1.
    let (hdr, n) = server.open_padded(&frame[..len], &mut out).unwrap();
    assert_eq!(hdr.epoch_low, 1);
    assert_eq!(server.rx_epoch(), 1);
    assert_eq!(&out[..n], b"rekey-hello");
}

#[test]
fn test_open_padded_buffer_too_small_retry() {
    let (mut client, mut server) = make_pair();
    let payload = [0x5Au8; 64];
    let mut wire = [0u8; 512];
    let flen = client.seal_padded(&payload, 0, &[0x11; 8], &mut wire).unwrap();

    let mut tiny = [0u8; 8];
    assert_eq!(server.open_padded(&wire[..flen], &mut tiny), Err(EnvelopeError::BufferTooSmall));
    let mut ok_out = [0u8; 128];
    let (hdr, n) = server.open_padded(&wire[..flen], &mut ok_out).unwrap();
    assert_eq!((hdr.seq, n, &ok_out[..n]), (0, payload.len(), payload.as_slice()));
    assert_eq!(server.open_padded(&wire[..flen], &mut ok_out), Err(EnvelopeError::ReplayDetected));
}
