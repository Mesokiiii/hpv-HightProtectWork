//! Low-level zero-allocation URI building blocks: Base64, percent-coding,
//! host:port/authority splitting, and `ServerProfile` / `ProxyKind`.

pub mod base64;
pub mod base64_strict;
pub mod common;
pub mod kind;
pub mod percent;
pub mod split;
pub mod util;

pub use base64::{
    decode_base64_bytes, decode_base64_flexible, encode_base64, encode_base64_url_nopad,
};
pub use base64_strict::decode_base64_url_nopad_strict;
pub use common::{parse_host_port, parse_host_port_opt_default, ProxyKind, ServerProfile};
pub use percent::{percent_decode, percent_decode_strict, percent_encode, query_iter, QueryIter};
pub use split::{split_raw_uri, RawUriParts};
pub use util::{ascii_eq_ignore_case, zeroize_bytes, zeroize_string};
