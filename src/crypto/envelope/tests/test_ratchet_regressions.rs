//! Regression tests for forged `FLAG_REKEY` DoS cache, uncommitted rekey retries,
//! and `rekey()` epoch-desync guard.

use crate::crypto::envelope::cascade::header::FLAG_REKEY;
use crate::crypto::envelope::combiner::dual_prf::combine_hybrid_secrets;
use crate::crypto::envelope::combiner::transcript::Transcript;
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;

fn make_pair() -> (RatchetChannel, RatchetChannel) {
    let mut tr = Transcript::default_v1();
    tr.absorb(b"test", b"ratchet-regressions");
    let digest = tr.finalize_folded();
    let master = combine_hybrid_secrets(&[0xD1; 32], &[0xE2; 32], &[0xF3; 32], &digest);
    (
        RatchetChannel::new_initiator(&master, 2_000),
        RatchetChannel::new_responder(&master, 2_000),
    )
}

#[test]
fn test_open_padded_rekey_forged_and_retry_without_epoch_commit() {
    let (mut client, mut server) = make_pair();
    let payload = b"rekey-retry-payload-bytes-0123456789";
    let mut wire = [0u8; 512];
    let mut out = [0u8; 512];

    client.rekey_tx(None, 2_010);
    let flen = client.seal_padded(payload, FLAG_REKEY, &[0x22; 8], &mut wire).unwrap();

    // Flood of forged FLAG_REKEY packets fails outer auth and leaves epoch/window untouched.
    let mut forged = wire[..flen].to_vec();
    forged[flen - 1] ^= 0x55;
    for _ in 0..4 {
        assert_eq!(server.open_padded(&forged, &mut out), Err(EnvelopeError::OuterAuthFailed));
        assert_eq!(server.rx_epoch(), 0);
    }

    // Authentic FLAG_REKEY frame with undersized output buffer must NOT advance RX epoch.
    let mut tiny = [0u8; 4];
    assert_eq!(server.open_padded(&wire[..flen], &mut tiny), Err(EnvelopeError::BufferTooSmall));
    assert_eq!(server.rx_epoch(), 0);

    // Retrying with sufficient buffer commits epoch 1 and returns plaintext.
    let (hdr, n) = server.open_padded(&wire[..flen], &mut out).unwrap();
    assert_eq!(hdr.epoch_low, 1);
    assert_eq!(server.rx_epoch(), 1);
    assert_eq!(&out[..n], payload);
}

#[test]
#[should_panic(expected = "synchronized tx and rx epochs")]
fn test_rekey_panics_on_epoch_desync() {
    let (mut client, _server) = make_pair();
    client.rekey_tx(None, 2_005);
    assert_ne!(client.tx_epoch(), client.rx_epoch());
    let _ = client.rekey(None, 2_006);
}
