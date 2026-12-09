//! Error type for zero-copy Protobuf decoding.

use core::fmt;

/// Errors raised while decoding a binary Protobuf buffer.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ProtoError {
    InvalidVarint,
    InvalidTag,
    UnsupportedWireType(u8),
    Truncated,
    LengthOverflow,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidVarint => f.write_str("invalid protobuf varint"),
            Self::InvalidTag => f.write_str("invalid protobuf field tag"),
            Self::UnsupportedWireType(w) => write!(f, "unsupported protobuf wire type {w}"),
            Self::Truncated => f.write_str("truncated protobuf payload"),
            Self::LengthOverflow => f.write_str("protobuf length field overflow"),
        }
    }
}

impl std::error::Error for ProtoError {}
