//! SOCKS5 (RFC 1928 / RFC 1929) proxy parser, server handshake, and TCP relay.

pub mod auth;
pub mod consts;
pub mod handshake;
pub mod proto;
pub mod relay;
mod relay_dpi;

pub use auth::Socks5Credentials;
pub use consts::*;
pub use handshake::{
    accept_socks5, accept_socks5_with_auth, read_socks5_request, send_socks5_reply,
};
pub use proto::{encode_method_select, encode_reply, parse_connect_request, parse_greeting};
pub use relay::{relay_bidirectional, relay_bidirectional_dpi, RELAY_BUF_SIZE};
