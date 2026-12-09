//! HTTP CONNECT and plain HTTP proxy request parsing and tunnel establishment.

pub mod connect;
pub mod parser;
pub mod scan;

pub use connect::{
    handle_http_connect, read_http_connect, send_http_error, send_http_established,
    HTTP_200_ESTABLISHED, MAX_HTTP_HEADER_BYTES,
};
pub use parser::{parse_http_request, HttpMethod, HttpProxyReq};
pub use scan::find_header_end;
