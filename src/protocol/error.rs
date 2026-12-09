//! Error types for URI parsing, scheme decoding, and subscription handling.

use core::fmt;

/// Unified error type returned by all parsers in `crate::protocol`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Input URI or buffer was empty.
    EmptyInput,
    /// Missing `://` scheme delimiter.
    MissingScheme,
    /// Scheme is not recognized by any built-in protocol parser.
    UnsupportedScheme(String),
    /// Missing or malformed `host:port` authority section.
    InvalidHostPort,
    /// Missing required user/UUID/password credential in URI.
    MissingCredential,
    /// Invalid Base64 / Base64URL character or truncated quantum.
    InvalidBase64,
    /// Invalid UTF-8 sequence in decoded payload.
    InvalidUtf8,
    /// Malformed JSON payload (e.g. inside `vmess://`).
    InvalidJson(&'static str),
    /// Required protocol field was missing or empty.
    MissingField(&'static str),
    /// Invalid numeric or formatted parameter value.
    InvalidField(&'static str),
    /// Malformed HTTP URL, header injection, or invalid HTTP/1.1 response.
    InvalidHttp(&'static str),
    /// Response exceeded configured maximum byte limit.
    ResponseTooLarge,
    /// Underlying transport I/O error message.
    Io(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("empty protocol input"),
            Self::MissingScheme => f.write_str("missing '://' URI scheme separator"),
            Self::UnsupportedScheme(s) => write!(f, "unsupported proxy scheme: {s}"),
            Self::InvalidHostPort => f.write_str("invalid host:port authority"),
            Self::MissingCredential => f.write_str("missing credential in proxy URI"),
            Self::InvalidBase64 => f.write_str("invalid Base64/Base64URL payload"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in decoded payload"),
            Self::InvalidJson(msg) => write!(f, "invalid JSON payload: {msg}"),
            Self::MissingField(field) => write!(f, "missing required field: {field}"),
            Self::InvalidField(field) => write!(f, "invalid field value: {field}"),
            Self::InvalidHttp(msg) => write!(f, "invalid HTTP data: {msg}"),
            Self::ResponseTooLarge => f.write_str("subscription HTTP response exceeded size cap"),
            Self::Io(msg) => write!(f, "subscription I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ProtocolError {}
