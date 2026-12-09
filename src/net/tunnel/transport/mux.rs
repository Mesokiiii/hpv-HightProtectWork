//! Lightweight binary stream multiplexer framing over a single PQ tunnel.
//!
//! Wire header (7 bytes, big-endian):
//! `stream_id: u32 [0..4] | cmd: u8 [4] | len: u16 [5..7]`

use crate::net::tunnel::TunnelError;

/// Fixed serialized size of `MuxHeader` on the wire (7 bytes).
pub const MUX_HEADER_LEN: usize = 7;

/// Maximum payload carried by a single multiplexed frame (`u16::MAX`).
pub const MAX_MUX_PAYLOAD_LEN: usize = u16::MAX as usize;

/// Multiplexer control and data frame command codes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxCmd {
    Open = 1,
    Data = 2,
    Close = 3,
    KeepAlive = 4,
}

impl MuxCmd {
    /// Decodes a raw wire byte into a `MuxCmd`.
    #[inline]
    pub fn from_u8(byte: u8) -> Result<Self, TunnelError> {
        match byte {
            1 => Ok(Self::Open),
            2 => Ok(Self::Data),
            3 => Ok(Self::Close),
            4 => Ok(Self::KeepAlive),
            _ => Err(TunnelError::InvalidMuxFrame("unknown mux command code")),
        }
    }
}

/// Compact 7-byte stream multiplexer header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxHeader {
    pub stream_id: u32,
    pub cmd: MuxCmd,
    pub len: u16,
}

impl MuxHeader {
    /// Constructs a validated `MuxHeader`.
    #[inline]
    pub fn new(stream_id: u32, cmd: MuxCmd, len: u16) -> Result<Self, TunnelError> {
        let header = Self { stream_id, cmd, len };
        header.validate()?;
        Ok(header)
    }

    /// Constructs a keepalive control header (`stream_id = 0`, `len = 0`).
    #[inline]
    pub const fn keep_alive() -> Self {
        Self { stream_id: 0, cmd: MuxCmd::KeepAlive, len: 0 }
    }

    /// Validates command/stream_id invariants.
    #[inline]
    pub fn validate(&self) -> Result<(), TunnelError> {
        if self.cmd == MuxCmd::KeepAlive && (self.stream_id != 0 || self.len != 0) {
            return Err(TunnelError::InvalidMuxFrame(
                "keepalive requires stream_id=0 and len=0",
            ));
        }
        if self.cmd != MuxCmd::KeepAlive && self.stream_id == 0 {
            return Err(TunnelError::InvalidMuxFrame(
                "non-keepalive mux frames require stream_id != 0",
            ));
        }
        Ok(())
    }

    /// Encodes the header into a zero-allocation 7-byte big-endian array.
    #[inline]
    pub fn encode(&self) -> [u8; MUX_HEADER_LEN] {
        let id = self.stream_id.to_be_bytes();
        let len = self.len.to_be_bytes();
        [id[0], id[1], id[2], id[3], self.cmd as u8, len[0], len[1]]
    }

    /// Decodes a `MuxHeader` from the first 7 bytes of `buf`.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self, TunnelError> {
        if buf.len() < MUX_HEADER_LEN {
            return Err(TunnelError::InvalidLength {
                expected: MUX_HEADER_LEN,
                actual: buf.len(),
            });
        }
        let header = Self {
            stream_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            cmd: MuxCmd::from_u8(buf[4])?,
            len: u16::from_be_bytes([buf[5], buf[6]]),
        };
        header.validate()?;
        Ok(header)
    }

    /// Serializes header + payload into `out` with strict length verification.
    pub fn encode_frame(&self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), TunnelError> {
        self.validate()?;
        if payload.len() != self.len as usize {
            return Err(TunnelError::InvalidLength {
                expected: self.len as usize,
                actual: payload.len(),
            });
        }
        out.clear();
        out.reserve(MUX_HEADER_LEN + payload.len());
        out.extend_from_slice(&self.encode());
        out.extend_from_slice(payload);
        Ok(())
    }

    /// Zero-copy decode of a complete decrypted mux frame `(header, payload)`.
    #[inline]
    pub fn decode_frame(frame: &[u8]) -> Result<(Self, &[u8]), TunnelError> {
        let header = Self::decode(frame)?;
        let expected = MUX_HEADER_LEN + header.len as usize;
        if frame.len() != expected {
            return Err(TunnelError::InvalidLength {
                expected,
                actual: frame.len(),
            });
        }
        Ok((header, &frame[MUX_HEADER_LEN..]))
    }
}
