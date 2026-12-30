//! Cache-aligned wrappers, volatile zeroization, O(1) slabs, and lock-free SPSC rings.

pub mod aligned;
pub mod ringbuf;
pub mod ringbuf_split;
pub mod secret;
pub mod slab;
pub mod zeroize;

pub use aligned::{CacheAligned, CACHE_LINE_SIZE};
pub use ringbuf::{SpscConsumer, SpscProducer, SpscRing};
pub use secret::SecretBuf;
pub use slab::FixedSlab;
pub use zeroize::{zeroize_bytes, zeroize_slice, Zeroize};
