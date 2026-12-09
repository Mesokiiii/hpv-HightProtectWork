//! O(1), cache-aligned, zero-allocation async I/O runtime (Windows IOCP + Linux `epoll`),
//! buffer/connection pools, and hashed timing wheel.
//!
//! Replaces `happd.exe`'s global-mutex O(N) `std::map` I/O dispatch with offset-0
//! `IoContext` recovery (Windows), edge-triggered `epoll` + `eventfd` + `timerfd`
//! batching (Linux), intrusive-freelist `BufferPool`, generational `ConnTable`,
//! and an O(1) 256-slot hashed `TimingWheel`.

pub mod epoll;
pub mod iocp;
pub mod pool;
pub mod timer;

#[cfg(test)]
mod tests;

pub use epoll::{
    EpollEvent, EpollInterest, EpollReactor, EventFdWakeup, LinuxEventLoop, TimerFd,
    WakeupHandle, TIMER_TOKEN, WAKEUP_TOKEN,
};
pub use iocp::{CompletionEvent, CompletionPort, EventLoop, IoContext, IoOp, EVENT_BATCH_SIZE};
pub use pool::{BufferPool, ConnHandle, ConnTable, PacketBuf, INVALID_BUF_IDX, PACKET_BUF_CAP};
pub use timer::{MonotonicClock, TimerId, TimingWheel, WHEEL_SLOTS};
