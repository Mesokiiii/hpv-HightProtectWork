//! Pure-Rust DPI bypass: zero-copy TLS SNI extraction & ClientHello fragmentation.

pub mod bypass;
pub mod fragment;
pub mod policy;
pub mod tls_hello;

pub use bypass::write_with_dpi_bypass;
pub use fragment::plan_fragments;
pub use policy::{FragmentPolicy, TLS_MAX_RECORD_PAYLOAD};
pub use tls_hello::{
    extract_sni, find_sni_offset, is_tls_client_hello, parse_record_header, TlsRecordHeader,
};
