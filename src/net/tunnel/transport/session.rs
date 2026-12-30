//! Handshake establishment, stream multiplexing, and epoch accessors on `PqTunnelStream`.

use std::io::{Read, Write};

use crate::net::tunnel::handshake::frame::{
    read_client_hello, read_server_hello, write_handshake_frame,
};
use crate::net::tunnel::handshake::init::ClientHandshake;
use crate::net::tunnel::handshake::resp::server_respond;
use crate::net::tunnel::handshake::shared::monotonic_secs;
use crate::net::tunnel::TunnelError;

use super::mux::MuxHeader;
use super::stream::PqTunnelStream;

impl<S: Read + Write> PqTunnelStream<S> {
    /// Performs the full client-side PQ hybrid handshake over `stream` and
    /// returns an encrypted `PqTunnelStream`.
    pub fn connect_handshake(mut stream: S, psk: [u8; 32]) -> Result<Self, TunnelError> {
        let (handshake, client_hello) = ClientHandshake::start(psk)?;
        write_handshake_frame(&mut stream, &client_hello)?;
        let server_hello = read_server_hello(&mut stream)?;
        let channel = handshake.finish(&server_hello)?;
        Ok(Self::new(stream, channel))
    }

    /// Performs the full server-side PQ hybrid handshake over `stream` and
    /// returns an encrypted `PqTunnelStream`.
    pub fn accept_handshake(mut stream: S, psk: &[u8; 32]) -> Result<Self, TunnelError> {
        let client_hello = read_client_hello(&mut stream)?;
        let (server_hello, channel) = server_respond(&client_hello, psk)?;
        write_handshake_frame(&mut stream, &server_hello)?;
        Ok(Self::new(stream, channel))
    }

    /// Sends one multiplexed logical stream frame encrypted inside padded AEAD buckets.
    pub fn send_mux(&mut self, header: &MuxHeader, payload: &[u8]) -> Result<(), TunnelError> {
        let mut scratch = core::mem::take(&mut self.scratch.mux_buf);
        let res = header
            .encode_frame(payload, &mut scratch)
            .and_then(|()| self.send_padded(&scratch));
        self.scratch.mux_buf = scratch;
        res
    }

    /// Receives and decodes one multiplexed logical stream frame.
    pub fn recv_mux(&mut self) -> Result<(MuxHeader, Vec<u8>), TunnelError> {
        let raw = self.recv_padded()?;
        let (header, payload_slice) = MuxHeader::decode_frame(&raw)?;
        Ok((header, payload_slice.to_vec()))
    }

    /// Manually triggers a forward-secret TX epoch ratchet; the next frame sent
    /// carries `FLAG_REKEY` so the peer ratchets its RX keys automatically.
    #[inline]
    pub fn rekey_tx(&mut self) -> u64 {
        if self.tx_rekey_pending {
            return self.channel.tx_epoch();
        }
        let ep = self.channel.rekey_tx(None, monotonic_secs());
        self.tx_rekey_pending = true;
        ep
    }

    /// Returns the active TX cryptographic epoch.
    #[inline]
    pub fn tx_epoch(&self) -> u64 {
        self.channel.tx_epoch()
    }

    /// Returns the active RX cryptographic epoch.
    #[inline]
    pub fn rx_epoch(&self) -> u64 {
        self.channel.rx_epoch()
    }

    /// Flushes the underlying transport stream.
    #[inline]
    pub fn flush(&mut self) -> Result<(), TunnelError> {
        self.inner.flush()?;
        Ok(())
    }

    /// Borrows the underlying transport stream.
    #[inline]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Mutably borrows the underlying transport stream.
    #[inline]
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consumes the tunnel wrapper and returns the underlying stream while
    /// automatically dropping and zeroizing all keys and scratch buffers.
    #[inline]
    pub fn into_inner(self) -> S {
        self.inner
    }
}
