//! Post-Quantum Hybrid VPN Handshake (X25519 + ML-KEM-1024 + PSK + KMAC256).

pub mod frame;
pub mod init;
pub mod resp;
pub(crate) mod shared;
pub mod wire;

pub use frame::{
    read_client_hello, read_handshake_frame, read_server_hello, write_handshake_frame,
};
pub use init::ClientHandshake;
pub use resp::server_respond;
pub use wire::{
    ClientHello, ServerHello, CLIENT_HELLO_BODY_LEN, CLIENT_HELLO_WIRE_LEN, CONFIRM_MAC_LEN,
    HANDSHAKE_MAGIC, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN, NONCE_LEN, PROTOCOL_VERSION,
    SERVER_HELLO_BODY_LEN, SERVER_HELLO_WIRE_LEN, X25519_PK_LEN,
};
