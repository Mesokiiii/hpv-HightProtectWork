//! Lock-free `eventfd` cross-thread wakeup, `timerfd` monotonic ticker, and `WakeupHandle`.

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};
use std::io;
use std::sync::Arc;

use crate::lowlevel::memory::CacheAligned;

use super::abi::{
    ITimerSpec, CLOCK_MONOTONIC, EFD_CLOEXEC, EFD_NONBLOCK, TFD_CLOEXEC, TFD_NONBLOCK,
};
use super::sys;

/// Reserved epoll sentinel token for internal `eventfd` cross-thread wakeups.
pub const WAKEUP_TOKEN: u64 = u64::MAX;

/// Reserved epoll sentinel token for internal `timerfd` periodic/wheel ticks.
pub const TIMER_TOKEN: u64 = u64::MAX - 1;

/// RAII Linux `eventfd` (`EFD_NONBLOCK | EFD_CLOEXEC`) for O(1) lock-free wakeups.
pub struct EventFdWakeup {
    fd: i32,
}

impl EventFdWakeup {
    /// Creates a non-blocking, close-on-exec `eventfd` initialized to `0`.
    #[inline]
    pub fn new() -> io::Result<Self> {
        Ok(Self { fd: sys::eventfd_create(EFD_NONBLOCK | EFD_CLOEXEC)? })
    }

    /// Signals the `eventfd` by writing `1u64`, waking blocked `epoll_wait` immediately.
    #[inline]
    pub fn notify(&self) -> io::Result<()> { sys::write_u64_nb(self.fd, 1) }

    /// Drains the accumulated `eventfd` counter, returning `Ok(0)` on `EAGAIN`.
    #[inline]
    pub fn drain(&self) -> io::Result<u64> { sys::read_u64_nb(self.fd) }

    /// Borrows the raw `eventfd` file descriptor.
    #[inline]
    pub const fn raw_fd(&self) -> i32 { self.fd }
}

impl Drop for EventFdWakeup {
    fn drop(&mut self) { sys::close_fd(self.fd); }
}

impl fmt::Debug for EventFdWakeup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventFdWakeup").field("fd", &self.fd).finish()
    }
}

/// RAII Linux `timerfd` (`CLOCK_MONOTONIC | TFD_NONBLOCK | TFD_CLOEXEC`).
pub struct TimerFd {
    fd: i32,
}

impl TimerFd {
    /// Creates a monotonic, non-blocking, close-on-exec `timerfd`.
    #[inline]
    pub fn new() -> io::Result<Self> {
        Ok(Self { fd: sys::timerfd_open(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)? })
    }

    /// Arms (or disarms when `delay_ms == 0`) the relative monotonic timer in milliseconds.
    #[inline]
    pub fn arm_ms(&self, delay_ms: u64, interval_ms: u64) -> io::Result<()> {
        let spec = ITimerSpec::from_ms(delay_ms, interval_ms);
        sys::timerfd_arm(self.fd, &spec)
    }

    /// Disarms the timer (`it_value = 0`, `it_interval = 0`).
    #[inline]
    pub fn disarm(&self) -> io::Result<()> { self.arm_ms(0, 0) }

    /// Drains the number of timer expirations since the last read (`0` on `EAGAIN`).
    #[inline]
    pub fn drain(&self) -> io::Result<u64> { sys::read_u64_nb(self.fd) }

    /// Borrows the raw `timerfd` file descriptor.
    #[inline]
    pub const fn raw_fd(&self) -> i32 { self.fd }
}

impl Drop for TimerFd {
    fn drop(&mut self) { sys::close_fd(self.fd); }
}

impl fmt::Debug for TimerFd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimerFd").field("fd", &self.fd).finish()
    }
}

/// Cloneable, lock-free cross-thread handle to wake or shut down a [`super::LinuxEventLoop`].
#[derive(Clone, Debug)]
pub struct WakeupHandle {
    wakeup: Arc<EventFdWakeup>,
    shutdown: Arc<CacheAligned<AtomicBool>>,
}

impl WakeupHandle {
    #[inline]
    pub(crate) fn new(
        wakeup: Arc<EventFdWakeup>,
        shutdown: Arc<CacheAligned<AtomicBool>>,
    ) -> Self {
        Self { wakeup, shutdown }
    }

    /// Wakes the event loop immediately without setting the shutdown flag.
    #[inline]
    pub fn notify(&self) -> io::Result<()> { self.wakeup.notify() }

    /// Requests graceful shutdown and wakes any blocked `epoll_wait` immediately.
    #[inline]
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.wakeup.notify();
    }

    /// Returns `true` if shutdown has been requested.
    #[inline]
    pub fn is_shutdown(&self) -> bool { self.shutdown.load(Ordering::Acquire) }

    /// Returns the underlying `eventfd` raw file descriptor.
    #[inline]
    pub fn raw_fd(&self) -> i32 { self.wakeup.raw_fd() }
}
