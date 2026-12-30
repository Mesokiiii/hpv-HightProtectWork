//! Cascaded dual-family AEAD, deterministic anti-reuse nonces, and 16-byte wire headers.

pub mod dual_aead;
pub mod header;
pub mod nonce;
pub(crate) mod open;
pub(crate) mod wipe;

pub use dual_aead::{seal_into, CASCADE_OVERHEAD, INNER_TAG_LEN, OUTER_TAG_LEN};
pub use open::open_into;
pub use header::{
    WireHeader, FLAG_CONTROL, FLAG_KEEPALIVE, FLAG_MORE_FRAGMENTS, FLAG_PADDED, FLAG_REKEY,
    WIRE_HEADER_LEN, WIRE_VERSION_V1,
};
pub use nonce::{
    check_seq_limit, derive_arx_nonce, derive_spn_nonce, ARX_NONCE_LEN, MAX_MONOTONIC_SEQ,
    NONCE_SALT_LEN, SPN_NONCE_LEN,
};
