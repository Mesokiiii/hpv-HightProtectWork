//! O(1) edge-triggered Linux `epoll` reactor with zero-heap stack batching.

use core::fmt;
use std::io;

use crate::runtime::iocp::EVENT_BATCH_SIZE;
use crate::runtime::pool::ConnHandle;

use super::abi::{
    EpollEvent, EpollInterest, RawEpollEvent, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
    EPOLL_CTL_MOD,
};
use super::sys;

/// RAII wrapper around a Linux `epoll` file descriptor (`EPOLL_CLOEXEC`).
///
/// Mirrors [`crate::runtime::iocp::CompletionPort`] with O(1) fd registration and
/// zero-heap-allocation stack-batched polling (`EVENT_BATCH_SIZE = 64`).
pub struct EpollReactor {
    epfd: i32,
}

impl EpollReactor {
    /// Creates a new `epoll` instance with `EPOLL_CLOEXEC`.
    #[inline]
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            epfd: sys::epoll_create(EPOLL_CLOEXEC)?,
        })
    }

    /// Borrows the underlying raw `epoll` file descriptor.
    #[inline]
    pub const fn raw_fd(&self) -> i32 {
        self.epfd
    }

    /// Registers `fd` with `token` and `interest` (`EPOLL_CTL_ADD`).
    #[inline]
    pub fn register(&self, fd: i32, token: u64, interest: EpollInterest) -> io::Result<()> {
        let mut ev = RawEpollEvent::new(interest.bits(), token);
        sys::epoll_ctl_ev(self.epfd, EPOLL_CTL_ADD, fd, &mut ev)
    }

    /// Registers `fd` keyed by a generational [`ConnHandle`].
    #[inline]
    pub fn register_conn(
        &self,
        fd: i32,
        handle: ConnHandle,
        interest: EpollInterest,
    ) -> io::Result<()> {
        self.register(fd, handle.to_u64(), interest)
    }

    /// Updates `fd`'s token and interest mask (`EPOLL_CTL_MOD`).
    #[inline]
    pub fn reregister(&self, fd: i32, token: u64, interest: EpollInterest) -> io::Result<()> {
        let mut ev = RawEpollEvent::new(interest.bits(), token);
        sys::epoll_ctl_ev(self.epfd, EPOLL_CTL_MOD, fd, &mut ev)
    }

    /// Removes `fd` from this epoll instance (`EPOLL_CTL_DEL`).
    #[inline]
    pub fn deregister(&self, fd: i32) -> io::Result<()> {
        sys::epoll_ctl_del(self.epfd, EPOLL_CTL_DEL, fd)
    }

    /// Polls up to `out.len()` ready events using a zero-heap stack buffer of 64 entries.
    ///
    /// Retries automatically on `EINTR` and safely decodes packed `RawEpollEvent` structs.
    pub fn poll_batch(&self, out: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut raw = [RawEpollEvent::zeroed(); EVENT_BATCH_SIZE];
        let mut total = 0usize;
        let mut wait = timeout_ms;
        while total < out.len() {
            let chunk = (out.len() - total).min(EVENT_BATCH_SIZE);
            let ready = sys::epoll_wait_eintr(self.epfd, &mut raw[..chunk], wait)?;
            if ready == 0 {
                break;
            }
            for (dst, src) in out[total..total + ready].iter_mut().zip(&raw[..ready]) {
                *dst = src.decode();
            }
            total += ready;
            if ready < chunk {
                break;
            }
            wait = 0;
        }
        Ok(total)
    }
}

impl Drop for EpollReactor {
    fn drop(&mut self) {
        sys::close_fd(self.epfd);
    }
}

impl fmt::Debug for EpollReactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpollReactor")
            .field("epfd", &self.epfd)
            .finish()
    }
}
