//! Targeted regression tests for `PqTunnelStream` fragment bounds and rekey idempotency.

use std::io::Cursor;

use crate::crypto::envelope::cascade::header::FLAG_MORE_FRAGMENTS;
use crate::net::tunnel::handshake::{server_respond, ClientHandshake};
use crate::net::tunnel::transport::PqTunnelStream;
use crate::net::tunnel::TunnelError;

const TEST_PSK: [u8; 32] = [0x5C; 32];

fn make_pair() -> (
    crate::crypto::envelope::ratchet::state::RatchetChannel,
    crate::crypto::envelope::ratchet::state::RatchetChannel,
) {
    let (hs, ch) = ClientHandshake::start(TEST_PSK).expect("start");
    let (sh, srv_chan) = server_respond(&ch, &TEST_PSK).expect("respond");
    let cli_chan = hs.finish(&sh).expect("finish");
    (cli_chan, srv_chan)
}

#[test]
fn recv_padded_rejects_empty_more_fragments_and_short_frame() {
    let (mut cli_chan, srv_chan) = make_pair();
    let mut sealed = [0u8; 2048];
    let n = cli_chan
        .seal_padded(&[], FLAG_MORE_FRAGMENTS, &[0x33; 64], &mut sealed)
        .expect("seal empty frag");

    let mut wire = Vec::with_capacity(2 + n);
    wire.extend_from_slice(&(n as u16).to_be_bytes());
    wire.extend_from_slice(&sealed[..n]);

    let mut stream = PqTunnelStream::new(Cursor::new(wire), srv_chan);
    let err = stream.recv_padded().unwrap_err();
    assert!(matches!(err, TunnelError::InvalidLength { expected: 1, actual: 0 }));

    // Frame shorter than MIN_CIPHER_FRAME must return TunnelError::InvalidLength.
    let (_cli2, srv2) = make_pair();
    let short_wire = 4u16.to_be_bytes().to_vec();
    let mut s2 = PqTunnelStream::new(Cursor::new(short_wire), srv2);
    assert!(matches!(s2.recv_padded(), Err(TunnelError::InvalidLength { .. })));
}

#[test]
fn double_rekey_tx_does_not_skip_epoch() {
    let (cli_chan, _srv_chan) = make_pair();
    let mut client = PqTunnelStream::new(Cursor::new(Vec::new()), cli_chan);
    assert_eq!(client.tx_epoch(), 0);
    assert_eq!(client.rekey_tx(), 1);
    assert_eq!(client.rekey_tx(), 1);
    assert_eq!(client.tx_epoch(), 1);
}
