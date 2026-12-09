//! O(1) Windows I/O Completion Port runtime (`IoContext`, `CompletionPort`, `EventLoop`).

pub mod completion;
pub mod context;
pub mod event;
pub mod port;
pub(crate) mod port_sys;

pub use completion::{EventLoop, EVENT_BATCH_SIZE};
pub use context::{IoContext, IoOp};
pub use event::CompletionEvent;
pub use port::CompletionPort;
