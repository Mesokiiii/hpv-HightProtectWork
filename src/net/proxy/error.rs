//! Error types for SOCKS5, HTTP CONNECT, and DPI bypass proxy operations.

use std::fmt;
use std::io;

/// Unified error type returned by proxy parsers, handshakes, and encoders.
#[derive(Debug)]
pub enum ProxyError {
    /// Underlying socket or stream I/O error.
    Io(io::Error),
    /// Unexpected protocol version byte (e.g., SOCKS != 0x05 or RFC 1929 != 0x01).
    InvalidVersion(u8),
    /// Client offered no acceptable authentication method.
    UnsupportedMethod,
    /// RFC 1929 username/password authentication failed.
    AuthFailed,
    /// Unsupported SOCKS5 command (only CONNECT 0x01 is handled).
    UnsupportedCommand(u8),
    /// Unsupported SOCKS5 address type byte.
    UnsupportedAddrType(u8),
    /// Domain name is empty, > 255 bytes, non-UTF-8, or contains invalid characters.
    InvalidDomain,
    /// Invalid or missing TCP port number.
    InvalidPort,
    /// Malformed protocol frame or HTTP request line.
    MalformedRequest,
    /// HTTP request header block exceeded the maximum allowed size.
    HeaderTooLarge,
    /// HTTP method is not allowed for the requested handler (e.g., non-CONNECT).
    UnsupportedHttpMethod,
    /// Caller-provided output buffer is too small for the encoded message.
    BufferTooSmall,
    /// Stream or slice ended before the frame was complete.
    UnexpectedEof,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "proxy I/O error: {e}"),
            Self::InvalidVersion(v) => write!(f, "invalid protocol version: 0x{v:02x}"),
            Self::UnsupportedMethod => f.write_str("no acceptable SOCKS5 auth method"),
            Self::AuthFailed => f.write_str("SOCKS5 username/password authentication failed"),
            Self::UnsupportedCommand(c) => write!(f, "unsupported SOCKS5 command: 0x{c:02x}"),
            Self::UnsupportedAddrType(a) => write!(f, "unsupported SOCKS5 address type: 0x{a:02x}"),
            Self::InvalidDomain => f.write_str("invalid target domain name"),
            Self::InvalidPort => f.write_str("invalid target port"),
            Self::MalformedRequest => f.write_str("malformed proxy request"),
            Self::HeaderTooLarge => f.write_str("HTTP proxy headers exceed size limit"),
            Self::UnsupportedHttpMethod => f.write_str("unsupported HTTP proxy method"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::UnexpectedEof => f.write_str("unexpected end of proxy frame"),
        }
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ProxyError {
    #[inline]
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
