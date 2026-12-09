//! Local SOCKS5, HTTP CONNECT inbound proxies, and pure-Rust DPI bypass.

pub mod addr;
pub mod dpi;
pub mod error;
pub mod http;
pub mod relay;
pub mod socks5;

#[cfg(test)]
mod tests;

pub use addr::TargetAddr;
pub use dpi::{find_sni_offset, plan_fragments, write_with_dpi_bypass, FragmentPolicy};
pub use error::ProxyError;
pub use http::{handle_http_connect, parse_http_request, HttpMethod, HttpProxyReq};
pub use relay::{LocalProxyRelay, RelayPorts, RelayStats};
pub use socks5::{
    accept_socks5, accept_socks5_with_auth, relay_bidirectional, Socks5Credentials,
};
