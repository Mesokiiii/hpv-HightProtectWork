//! Zero-allocation packet buffer pool and generational O(1) connection table.

pub mod buf_pool;
pub mod conn_slab;
pub mod handle;
pub mod packet_buf;

pub use buf_pool::BufferPool;
pub use conn_slab::ConnTable;
pub use handle::ConnHandle;
pub use packet_buf::{PacketBuf, INVALID_BUF_IDX, PACKET_BUF_CAP};
