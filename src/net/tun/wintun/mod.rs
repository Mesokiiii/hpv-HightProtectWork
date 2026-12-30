//! Wintun dynamic DLL loader, RAII adapter/session, and in-memory loopback TUN.

pub mod adapter;
pub mod ffi;
pub mod loader;
mod loader_path;
pub mod loopback;
pub mod ring;

pub use adapter::{WintunAdapter, WintunSession};
pub use ffi::{
    Guid, WintunApi, WINTUN_MAX_IP_PACKET_SIZE, WINTUN_MAX_RING_CAPACITY,
    WINTUN_MIN_RING_CAPACITY,
};
pub use loader::WintunLib;
pub use loopback::LoopbackTun;
pub use ring::ReceivedPacket;
