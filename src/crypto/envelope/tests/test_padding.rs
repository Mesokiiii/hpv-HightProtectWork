//! Tests for deterministic nonces, wire header codec, bucketed padding, and timing jitter.

use crate::crypto::envelope::cascade::header::{WireHeader, FLAG_CONTROL, FLAG_PADDED};
use crate::crypto::envelope::cascade::nonce::{derive_arx_nonce, derive_spn_nonce, MAX_MONOTONIC_SEQ};
use crate::crypto::envelope::padding::frame::{
    pad_payload, select_bucket, unpad_payload, BUCKETS, MAX_BUCKET_PAYLOAD,
};
use crate::crypto::envelope::padding::jitter::{compute_jitter_us, JitterConfig, JitterGenerator};
use crate::crypto::envelope::EnvelopeError;

#[test]
fn test_wire_header_roundtrip_and_version_check() {
    let hdr = WireHeader::new(0x1234_5678, 0x0102_0304_0506_0708, FLAG_PADDED | FLAG_CONTROL, 12);
    let raw = hdr.to_bytes();
    assert_eq!(WireHeader::decode(&raw).unwrap(), hdr);

    // Invalid protocol version rejected.
    let mut bad = raw;
    bad[0] = 0x20;
    assert_eq!(WireHeader::decode(&bad), Err(EnvelopeError::InvalidHeader));

    // Non-zero reserved nibble rejected.
    let mut bad_res = raw;
    bad_res[0] |= 0x01;
    assert_eq!(WireHeader::decode(&bad_res), Err(EnvelopeError::InvalidHeader));
}

#[test]
fn test_nonce_uniqueness_and_monotonic_limit() {
    let salt = [0x5Au8; 12];
    assert_ne!(derive_arx_nonce(&salt, 0, 1).unwrap(), derive_arx_nonce(&salt, 0, 2).unwrap());
    assert_ne!(derive_arx_nonce(&salt, 0, 1).unwrap(), derive_arx_nonce(&salt, 1, 1).unwrap());
    assert_ne!(derive_spn_nonce(&salt, 0, 1).unwrap(), derive_spn_nonce(&salt, 1, 1).unwrap());
    assert_eq!(
        derive_spn_nonce(&salt, 0, MAX_MONOTONIC_SEQ),
        Err(EnvelopeError::SequenceExhausted)
    );
}

#[test]
fn test_constant_size_padding_buckets_and_jitter() {
    assert_eq!(select_bucket(0).unwrap(), 256);
    assert_eq!(select_bucket(254).unwrap(), 256);
    assert_eq!(select_bucket(255).unwrap(), 512);
    assert_eq!(select_bucket(1022).unwrap(), 1024);
    assert_eq!(select_bucket(MAX_BUCKET_PAYLOAD).unwrap(), 1408);
    assert_eq!(select_bucket(MAX_BUCKET_PAYLOAD + 1), Err(EnvelopeError::PayloadTooLarge));

    for &size in &[0usize, 13, 254, 255, 600, 1406] {
        let payload = vec![0x7Cu8; size];
        let mut padded = [0u8; 1408];
        let b_len = pad_payload(&payload, &[0xDE, 0xAD, 0xBE, 0xEF], &mut padded).unwrap();
        assert!(BUCKETS.contains(&b_len));
        let mut unpadded = [0u8; 1408];
        let u_len = unpad_payload(&padded[..b_len], &mut unpadded).unwrap();
        assert_eq!(u_len, size);
        assert_eq!(&unpadded[..u_len], payload.as_slice());
    }

    let mut bad = [0u8; 256];
    bad[0..2].copy_from_slice(&300u16.to_le_bytes());
    let mut out = [0u8; 256];
    assert_eq!(unpad_payload(&bad, &mut out), Err(EnvelopeError::InvalidPadding));
    assert_eq!(unpad_payload(&[0u8; 100], &mut out), Err(EnvelopeError::InvalidPadding));

    let cfg = JitterConfig::new(50, 500);
    let mut jg = JitterGenerator::from_seed(*b"nhpwseed", cfg);
    for _ in 0..64 {
        let d = jg.next_delay_us();
        assert!((50..=500).contains(&d));
    }
    assert!((10..=20).contains(&compute_jitter_us(u64::MAX, 10, 20)));
}
